//! Loading a database dump back in, so that a restore that didn't happen
//! can't pass for one that did.
//!
//! PostgreSQL: `pg_dumpall --clean` drops and recreates every database it
//! holds, and its roles. A database anything is connected to can't be
//! dropped, so other sessions on each one are ended as it's dropped (`WITH
//! (FORCE)` from PostgreSQL 13, `pg_terminate_backend` just before on older
//! servers). Any error stops the restore and fails it, except in the role
//! section, where two are expected and harmless: the role psql connects as
//! can be neither dropped nor created again (those two lines are left out),
//! and a role that still owns something in a database that isn't dropped
//! can't be dropped. Afterwards every database in the dump has to be there,
//! made anew, with at least the tables the dump creates in it.
//!
//! MySQL and MariaDB: the dump replaces each table, which waits for any
//! session holding that table open. Other sessions are ended first, and a
//! table still held fails the restore after [`MYSQL_LOCK_WAIT_SECS`] rather
//! than holding it up for the hour it may run. The client stops at the
//! first error, as it always has (never `--force`). Afterwards every
//! database in the dump has to have at least the tables it creates.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use daemon_jobs::{capture_child_as, run_child_fed, Captured, Failure, Progress};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

const RESTORE_TIME: Duration = Duration::from_secs(3600);
const QUERY_TIME: Duration = Duration::from_secs(60);

/// How long a MySQL restore waits for a table another session holds open.
pub const MYSQL_LOCK_WAIT_SECS: u32 = 120;

/// Runs the MySQL or MariaDB client in a container as root, with the
/// password its image was started with, passing on the arguments after
/// the script's own name. Run with `sh -c`; it has no single quotes.
pub const MYSQL_CLIENT_ARGS: &str = r#"C=mysql; command -v mariadb >/dev/null 2>&1 && C=mariadb; P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; if [ -n "$P" ]; then set -- -p"$P" "$@"; fi; exec $C -uroot "$@""#;

/// What a dump holds, read as it's loaded: each database in order, with
/// the number of tables the dump creates in it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DumpContents {
    pub databases: Vec<(String, usize)>,
}

impl DumpContents {
    fn database(&mut self, name: String) {
        self.databases.push((name, 0));
    }

    fn table(&mut self) {
        if let Some((_, tables)) = self.databases.last_mut() {
            *tables += 1;
        }
    }
}

/// Looks at a dump one line at a time as it's sent: None sends the line as
/// it is, Some sends that instead.
trait Lines: Send + 'static {
    fn line(&mut self, line: &[u8]) -> Option<Vec<u8>>;
}

fn without_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// A `pg_dumpall --clean --if-exists` script, rewritten as it's loaded and
/// counted. Only lines between statements are looked at: the rows of a
/// COPY pass through untouched.
pub struct PgScript {
    /// PostgreSQL 13 or newer, which can end a database's sessions as it
    /// drops it.
    force: bool,
    /// The role psql is connected as.
    connected_as: String,
    in_copy: bool,
    /// Still in the part before the first database's.
    globals: bool,
    /// ON_ERROR_STOP is off for now (the role section).
    lenient: bool,
    /// The key of the restricted mode the script is in, if it is. Dumps
    /// from PostgreSQL 13.22, 14.19, 15.14, 16.10, 17.6 and later run in
    /// it (`\\restrict`), where psql takes no backslash command but
    /// `\\unrestrict`.
    restricted: Option<String>,
    pub contents: DumpContents,
}

impl PgScript {
    /// For a server of `server_version_num`, with psql connected as
    /// `connected_as`.
    pub fn new(server_version: u32, connected_as: &str) -> Self {
        Self {
            force: server_version >= 130000,
            connected_as: connected_as.to_string(),
            in_copy: false,
            globals: true,
            lenient: false,
            restricted: None,
            contents: DumpContents::default(),
        }
    }

    /// Turns ON_ERROR_STOP on or off, stepping out of restricted mode and
    /// back into it with the dump's own key if it's in it.
    fn set_lenient(&mut self, lenient: bool, out: &mut Vec<u8>) {
        if self.lenient == lenient {
            return;
        }
        self.lenient = lenient;
        let set = format!(
            "\\set ON_ERROR_STOP {}\n",
            if lenient { "off" } else { "on" }
        );
        match &self.restricted {
            Some(key) => out.extend_from_slice(
                format!("\\unrestrict {key}\n{set}\\restrict {key}\n").as_bytes(),
            ),
            None => out.extend_from_slice(set.as_bytes()),
        }
    }

    fn strict(&mut self, out: &mut Vec<u8>) {
        self.set_lenient(false, out);
    }

    fn rewrite(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        if self.in_copy {
            if without_eol(line) == b"\\." {
                self.in_copy = false;
            }
            return None;
        }
        let text = std::str::from_utf8(without_eol(line)).ok()?;
        if text.starts_with("COPY ") && text.ends_with(" FROM stdin;") {
            self.in_copy = true;
            return None;
        }
        if let Some(key) = text.strip_prefix("\\restrict ") {
            self.restricted = Some(key.trim().to_string());
            return None;
        }
        if text.starts_with("\\unrestrict ") {
            self.restricted = None;
            return None;
        }
        let mut out = Vec::new();
        if let Some(name) = database_marker(text) {
            self.strict(&mut out);
            self.globals = false;
            self.contents.database(name);
            out.extend_from_slice(line);
            return Some(out);
        }
        if self.globals && text.starts_with("\\connect ") {
            self.strict(&mut out);
            self.globals = false;
            out.extend_from_slice(line);
            return Some(out);
        }
        if let Some((if_exists, name, ident)) = drop_database(text) {
            // Never lenient: a database that isn't dropped isn't replaced.
            self.strict(&mut out);
            let if_exists = if if_exists { "IF EXISTS " } else { "" };
            if self.force {
                out.extend_from_slice(
                    format!("DROP DATABASE {if_exists}{ident} WITH (FORCE);\n").as_bytes(),
                );
            } else {
                let body = format!(
                    "BEGIN PERFORM pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE datname = {} AND pid <> pg_catalog.pg_backend_pid(); END",
                    literal(&name)
                );
                let tag = dollar_tag(&body);
                out.extend_from_slice(format!("DO {tag}{body}{tag};\n").as_bytes());
                out.extend_from_slice(line);
            }
            return Some(out);
        }
        if self.globals {
            if let Some(role) = role_statement(text) {
                self.set_lenient(true, &mut out);
                if role == self.connected_as {
                    out.extend_from_slice(
                        format!("-- left out, as psql is connected as it: {text}\n").as_bytes(),
                    );
                } else {
                    out.extend_from_slice(line);
                }
                return Some(out);
            }
        } else if is_table_header(text) {
            self.contents.table();
        }
        None
    }
}

impl Lines for PgScript {
    fn line(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        self.rewrite(line)
    }
}

/// `-- Database "app" dump`, which pg_dumpall writes before each database.
fn database_marker(text: &str) -> Option<String> {
    text.strip_prefix("-- Database \"")?
        .strip_suffix("\" dump")
        .map(str::to_string)
}

/// pg_dump's header before each table it creates.
fn is_table_header(text: &str) -> bool {
    text.starts_with("-- Name: ") && text.contains("; Type: TABLE; Schema: ")
}

/// An identifier as pg_dump writes one, its name, and what follows it.
fn ident(text: &str) -> Option<(String, &str)> {
    if let Some(quoted) = text.strip_prefix('"') {
        let mut name = String::new();
        let mut chars = quoted.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if c == '"' {
                if chars.peek().is_some_and(|(_, next)| *next == '"') {
                    chars.next();
                    name.push('"');
                } else {
                    return Some((name, &quoted[i + 1..]));
                }
            } else {
                name.push(c);
            }
        }
        return None;
    }
    let end = text
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '$'))
        .unwrap_or(text.len());
    (end > 0).then(|| (text[..end].to_string(), &text[end..]))
}

/// `DROP DATABASE [IF EXISTS] name;`: whether IF EXISTS, the name, and the
/// identifier as written.
fn drop_database(text: &str) -> Option<(bool, String, &str)> {
    let rest = text.strip_prefix("DROP DATABASE ")?;
    let (if_exists, rest) = match rest.strip_prefix("IF EXISTS ") {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (name, after) = ident(rest)?;
    (after == ";").then(|| (if_exists, name, &rest[..rest.len() - 1]))
}

/// The role a `DROP ROLE [IF EXISTS] name;` or `CREATE ROLE name;` line is
/// about.
fn role_statement(text: &str) -> Option<String> {
    let rest = text
        .strip_prefix("DROP ROLE IF EXISTS ")
        .or_else(|| text.strip_prefix("DROP ROLE "))
        .or_else(|| text.strip_prefix("CREATE ROLE "))?;
    let (name, after) = ident(rest)?;
    (after == ";").then_some(name)
}

/// A string literal for SQL.
fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// A dollar-quote tag that isn't in `body`.
fn dollar_tag(body: &str) -> String {
    let mut tag = String::from("serveros");
    while body.contains(&format!("${tag}$")) {
        tag.push('_');
    }
    format!("${tag}$")
}

/// A value for a libpq connection string.
fn conninfo_value(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// Sends a dump to `to` a line at a time through `lines`, and gives it back
/// once the whole file has gone.
async fn feed<L: Lines>(
    path: PathBuf,
    mut lines: L,
    mut to: tokio::io::DuplexStream,
) -> std::io::Result<L> {
    let file = tokio::fs::File::open(&path).await?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf).await? == 0 {
            break;
        }
        match lines.line(&buf) {
            Some(rewritten) => to.write_all(&rewritten).await?,
            None => to.write_all(&buf).await?,
        }
    }
    to.shutdown().await?;
    Ok(lines)
}

/// Loads `dump` into a client that reads it on its standard input, looking
/// at it on the way with `lines`, which comes back once all of it went in.
#[allow(clippy::too_many_arguments)]
async fn load<L: Lines>(
    program: &str,
    args: &[String],
    run_as: Option<(u32, u32)>,
    dump: &Path,
    lines: L,
    what: &str,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<L, Failure> {
    let (reader, writer) = tokio::io::duplex(256 * 1024);
    let feeding = tokio::spawn(feed(dump.to_path_buf(), lines, writer));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = run_child_fed(
        program,
        &args,
        None,
        &[],
        RESTORE_TIME,
        cancel,
        progress,
        run_as,
        Box::new(reader),
    )
    .await;
    let fed = feeding.await;
    if !outcome.success() {
        return Err(crate::snapshot::failure("restore", outcome, what));
    }
    // A client that read to the end of what it was given and stopped
    // there succeeds, but only with what it got.
    match fed {
        Ok(Ok(lines)) => Ok(lines),
        Ok(Err(e)) => Err(Failure::new(
            "restore",
            format!("the dump couldn't be read to the end ({e}), so it wasn't all restored"),
        )),
        Err(e) => Err(Failure::new(
            "restore",
            format!("the dump couldn't be sent to {what}: {e}"),
        )),
    }
}

fn query_failure(what: &str, captured: Captured) -> Failure {
    match captured {
        Captured::Exited { code, stderr, .. } => {
            Failure::new("restore", format!("{what} exited {code}")).with_output(stderr)
        }
        Captured::TimedOut => Failure::new("restore", format!("{what} timed out")),
        Captured::Cancelled => Failure::new("cancelled", format!("{what} cancelled")),
        Captured::Unstartable(e) => {
            Failure::new("restore", e).with_next_step(format!("Install {what} on the machine."))
        }
    }
}

/// Where psql reaches the server: the machine's own, as the database's
/// system account, or a container's, as the user it was started with.
#[derive(Debug, Clone, Copy)]
pub enum Postgres<'a> {
    Native { run_as: Option<(u32, u32)> },
    Container { container: &'a str, user: &'a str },
}

/// A cluster as psql sees it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Cluster {
    /// `server_version_num`, like 160004.
    pub version: u32,
    /// The role psql is connected as.
    pub user: String,
    /// Each database and its oid.
    #[serde(default)]
    pub databases: BTreeMap<String, String>,
}

const CLUSTER_SQL: &str = "SELECT pg_catalog.json_build_object('version', pg_catalog.current_setting('server_version_num')::int, 'user', current_user, 'databases', (SELECT pg_catalog.json_object_agg(datname, oid::text) FROM pg_catalog.pg_database))";

/// A database's tables, as the dump counts them: ordinary and partitioned
/// ones outside the system schemas, but not an extension's own.
const TABLES_SQL: &str = "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = c.oid AND d.deptype = 'e')";

impl Postgres<'_> {
    /// psql with `args`, and who it runs as.
    fn psql(&self, stdin: bool, args: &[&str]) -> (String, Vec<String>, Option<(u32, u32)>) {
        let args = args.iter().map(|a| a.to_string());
        match self {
            Self::Native { run_as } => (
                "psql".into(),
                std::iter::once("-X".to_string()).chain(args).collect(),
                *run_as,
            ),
            Self::Container { container, user } => {
                let mut all = vec!["exec".to_string()];
                if stdin {
                    all.push("-i".into());
                }
                all.extend(
                    [*container, "psql", "-X", "-U", user]
                        .iter()
                        .map(|s| s.to_string()),
                );
                all.extend(args);
                ("docker".into(), all, None)
            }
        }
    }

    async fn query(
        &self,
        database: &str,
        sql: &str,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<String, Failure> {
        let dbname = format!("dbname={}", conninfo_value(database));
        let (program, args, run_as) = self.psql(
            false,
            &[
                "-q",
                "-t",
                "-A",
                "-v",
                "ON_ERROR_STOP=1",
                "-d",
                &dbname,
                "-c",
                sql,
            ],
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match capture_child_as(&program, &args, &[], QUERY_TIME, cancel, 1000, run_as).await {
            Captured::Exited {
                code: 0, stdout, ..
            } => Ok(stdout.join("\n").trim().to_string()),
            other => Err(query_failure("psql", other)),
        }
    }

    pub async fn cluster(&self, cancel: &mut watch::Receiver<bool>) -> Result<Cluster, Failure> {
        let json = self.query("postgres", CLUSTER_SQL, cancel).await?;
        serde_json::from_str(&json).map_err(|e| {
            Failure::new(
                "restore",
                format!("PostgreSQL's answer about its databases couldn't be read: {e}"),
            )
        })
    }

    async fn tables(
        &self,
        database: &str,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<usize, Failure> {
        let count = self.query(database, TABLES_SQL, cancel).await?;
        count.parse().map_err(|_| {
            Failure::new(
                "restore",
                format!("PostgreSQL's count of the tables in {database} couldn't be read"),
            )
        })
    }
}

/// Whether a PostgreSQL restore did what the dump says: each database in
/// it there, made anew (a different oid from before, when it was there
/// before), with at least the dump's tables. A line saying what was
/// restored, or what wasn't.
pub fn check_postgres(
    dump: &DumpContents,
    before: &Cluster,
    after: &Cluster,
    tables: &BTreeMap<String, usize>,
) -> Result<String, String> {
    if dump.databases.is_empty() {
        return Err("the dump names no databases, so nothing can be said to be restored".into());
    }
    let mut restored = Vec::new();
    for (name, expected) in &dump.databases {
        let Some(oid) = after.databases.get(name) else {
            return Err(format!("database {name} isn't there after the restore"));
        };
        if before.databases.get(name) == Some(oid) {
            return Err(format!(
                "database {name} is the one that was there before: it wasn't dropped, so it wasn't replaced"
            ));
        }
        let found = tables.get(name).copied().unwrap_or(0);
        if found < *expected {
            return Err(format!(
                "database {name} has {found} of the {expected} tables in the dump"
            ));
        }
        restored.push(match expected {
            0 => name.clone(),
            1 => format!("{name} (1 table)"),
            n => format!("{name} ({n} tables)"),
        });
    }
    Ok(format!(
        "restored {} database{}: {}",
        restored.len(),
        if restored.len() == 1 { "" } else { "s" },
        restored.join(", ")
    ))
}

/// Restores a `pg_dumpall --clean --if-exists` dump, as the module says.
pub async fn load_postgres(
    server: Postgres<'_>,
    dump: &Path,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let before = server.cluster(cancel).await.map_err(|f| Failure {
        message: format!(
            "couldn't reach PostgreSQL, so nothing was restored: {}",
            f.message
        ),
        ..f
    })?;
    progress
        .line(if before.version >= 130000 {
            "other sessions on each database are ended as it's replaced"
        } else {
            "other sessions on each database are ended just before it's replaced"
        })
        .await;
    let script = PgScript::new(before.version, &before.user);
    // Errors go to the log; what statements return goes nowhere.
    let (program, args, run_as) = server.psql(
        true,
        &[
            "-q",
            "-o",
            "/dev/null",
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            "-",
            "-d",
            "postgres",
        ],
    );
    let script = load(
        &program, &args, run_as, dump, script, "psql", cancel, progress,
    )
    .await?;

    progress.phase("check", Some(90)).await;
    let after = server.cluster(cancel).await?;
    let mut tables = BTreeMap::new();
    for (name, _) in &script.contents.databases {
        if after.databases.contains_key(name) {
            tables.insert(name.clone(), server.tables(name, cancel).await?);
        }
    }
    let line = check_postgres(&script.contents, &before, &after, &tables)
        .map_err(|why| Failure::new("restore", format!("the restore didn't take: {why}")))?;
    progress.line(line).await;
    Ok(())
}

/// Where the MySQL or MariaDB client reaches the server: the machine's
/// own, as root, or a container's, as root with its image's password.
#[derive(Debug, Clone, Copy)]
pub enum Mysql<'a> {
    Native,
    Container { container: &'a str },
}

/// A mysqldump of every database, counted as it's loaded.
#[derive(Default)]
pub struct MysqlScan {
    pub contents: DumpContents,
}

impl Lines for MysqlScan {
    fn line(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        if !line.starts_with(b"-- ") {
            return None;
        }
        let text = std::str::from_utf8(without_eol(line)).ok()?;
        if let Some(name) = text
            .strip_prefix("-- Current Database: `")
            .and_then(|rest| rest.strip_suffix('`'))
        {
            self.contents.database(name.replace("``", "`"));
        } else if text.starts_with("-- Table structure for table `") {
            self.contents.table();
        }
        None
    }
}

/// Other sessions, which could hold a table the restore replaces: every
/// client but this one, never the server's own threads or a replica's.
const SESSIONS_SQL: &str = "SELECT id FROM information_schema.processlist WHERE id <> CONNECTION_ID() AND user NOT IN ('system user', 'event_scheduler') AND command NOT IN ('Daemon', 'Binlog Dump', 'Binlog Dump GTID', 'Killed')";

const TABLE_COUNTS_SQL: &str = "SELECT table_schema, COUNT(*) FROM information_schema.tables WHERE table_type IN ('BASE TABLE', 'SYSTEM VERSIONED', 'SEQUENCE') GROUP BY table_schema";

impl Mysql<'_> {
    fn client(&self, stdin: bool, args: &[&str]) -> (String, Vec<String>) {
        let args = args.iter().map(|a| a.to_string());
        match self {
            Self::Native => ("mysql".into(), args.collect()),
            Self::Container { container } => {
                let mut all = vec!["exec".to_string()];
                if stdin {
                    all.push("-i".into());
                }
                all.extend(
                    [*container, "sh", "-c", MYSQL_CLIENT_ARGS, "sh"]
                        .iter()
                        .map(|s| s.to_string()),
                );
                all.extend(args);
                ("docker".into(), all)
            }
        }
    }

    async fn query(
        &self,
        sql: &str,
        force: bool,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Vec<String>, Failure> {
        let mut args = vec!["-N", "-B"];
        if force {
            args.push("--force");
        }
        args.extend(["-e", sql]);
        let (program, args) = self.client(false, &args);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match capture_child_as(&program, &args, &[], QUERY_TIME, cancel, 100_000, None).await {
            Captured::Exited {
                code: 0, stdout, ..
            } => Ok(stdout),
            other => Err(query_failure("mysql", other)),
        }
    }
}

/// A value as `mysql -B` prints it, with its escapes undone.
fn unescape_batch(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('0') => out.push('\0'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// `schema<TAB>count` lines, as a map.
pub fn table_counts(lines: &[String]) -> BTreeMap<String, usize> {
    lines
        .iter()
        .filter_map(|line| {
            let (schema, count) = line.rsplit_once('\t')?;
            Some((unescape_batch(schema), count.trim().parse().ok()?))
        })
        .collect()
}

/// Whether a MySQL restore left each database in the dump with at least
/// the tables it creates there. A line saying what was restored.
pub fn check_mysql(
    dump: &DumpContents,
    tables: &BTreeMap<String, usize>,
) -> Result<String, String> {
    if dump.databases.is_empty() {
        return Err("the dump names no databases, so nothing can be said to be restored".into());
    }
    for (name, expected) in &dump.databases {
        let found = tables.get(name).copied().unwrap_or(0);
        if found < *expected {
            return Err(format!(
                "database {name} has {found} of the {expected} tables in the dump"
            ));
        }
    }
    let names: Vec<&str> = dump.databases.iter().map(|(n, _)| n.as_str()).collect();
    Ok(format!(
        "restored {} database{}: {}",
        names.len(),
        if names.len() == 1 { "" } else { "s" },
        names.join(", ")
    ))
}

/// Restores a `mysqldump --all-databases` dump, as the module says.
pub async fn load_mysql(
    server: Mysql<'_>,
    dump: &Path,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let sessions = server
        .query(SESSIONS_SQL, false, cancel)
        .await
        .map_err(|f| Failure {
            message: format!(
                "couldn't reach MySQL, so nothing was restored: {}",
                f.message
            ),
            ..f
        })?;
    let ids: Vec<u64> = sessions
        .iter()
        .filter_map(|id| id.trim().parse().ok())
        .collect();
    if !ids.is_empty() {
        progress
            .line(format!(
                "ending {} other session{} first, so none holds a table the restore replaces",
                ids.len(),
                if ids.len() == 1 { "" } else { "s" }
            ))
            .await;
        // One that has gone already is no reason to stop.
        let kills: String = ids
            .iter()
            .map(|id| format!("KILL CONNECTION {id};"))
            .collect();
        if let Err(f) = server.query(&kills, true, cancel).await {
            progress
                .line(format!("some sessions couldn't be ended: {}", f.message))
                .await;
        }
    }

    let init = format!("--init-command=SET SESSION lock_wait_timeout={MYSQL_LOCK_WAIT_SECS}");
    let (program, args) = server.client(true, &[&init]);
    let scan = load(
        &program,
        &args,
        None,
        dump,
        MysqlScan::default(),
        "mysql",
        cancel,
        progress,
    )
    .await?;

    progress.phase("check", Some(90)).await;
    let counts = table_counts(&server.query(TABLE_COUNTS_SQL, false, cancel).await?);
    let line = check_mysql(&scan.contents, &counts)
        .map_err(|why| Failure::new("restore", format!("the restore didn't take: {why}")))?;
    progress.line(line).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape of `pg_dumpall --clean --if-exists` from PostgreSQL 16,
    /// cut down: an app database with two tables (one with a row that
    /// looks like a statement), template1 and postgres.
    const PG_DUMP: &str = r#"--
-- PostgreSQL database cluster dump
--

SET default_transaction_read_only = off;

SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;

--
-- Drop databases (except postgres and template1)
--

DROP DATABASE IF EXISTS "Shop ""EU""";
DROP DATABASE IF EXISTS app;




--
-- Drop roles
--

DROP ROLE IF EXISTS app;
DROP ROLE IF EXISTS postgres;


--
-- Roles
--

CREATE ROLE app;
ALTER ROLE app WITH NOSUPERUSER INHERIT NOCREATEROLE NOCREATEDB LOGIN NOREPLICATION NOBYPASSRLS PASSWORD 'SCRAM-SHA-256$4096:x';
CREATE ROLE postgres;
ALTER ROLE postgres WITH SUPERUSER INHERIT CREATEROLE CREATEDB LOGIN REPLICATION BYPASSRLS;

--
-- User Configurations
--








--
-- Databases
--

--
-- Database "template1" dump
--

--
-- PostgreSQL database dump
--

SET statement_timeout = 0;

UPDATE pg_catalog.pg_database SET datistemplate = false WHERE datname = 'template1';
DROP DATABASE IF EXISTS template1;
--
-- Name: template1; Type: DATABASE; Schema: -; Owner: postgres
--

CREATE DATABASE template1 WITH TEMPLATE = template0 ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'C.UTF-8';


ALTER DATABASE template1 OWNER TO postgres;

\connect template1

--
-- PostgreSQL database dump complete
--

--
-- Database "app" dump
--

--
-- PostgreSQL database dump
--

--
-- Name: app; Type: DATABASE; Schema: -; Owner: app
--

CREATE DATABASE app WITH TEMPLATE = template0 ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'C.UTF-8';


ALTER DATABASE app OWNER TO app;

\connect app

--
-- Name: notes; Type: TABLE; Schema: public; Owner: app
--

CREATE TABLE public.notes (
    id integer NOT NULL,
    body text
);

--
-- Name: users; Type: TABLE; Schema: public; Owner: app
--

CREATE TABLE public.users (
    id integer NOT NULL
);

--
-- Data for Name: notes; Type: TABLE DATA; Schema: public; Owner: app
--

COPY public.notes (id, body) FROM stdin;
1	DROP DATABASE IF EXISTS app;
2	-- Database "evil" dump
\.


--
-- PostgreSQL database dump complete
--

--
-- Database "postgres" dump
--

--
-- PostgreSQL database dump
--

DROP DATABASE IF EXISTS postgres;
--
-- Name: postgres; Type: DATABASE; Schema: -; Owner: postgres
--

CREATE DATABASE postgres WITH TEMPLATE = template0 ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'C.UTF-8';

\connect postgres

--
-- PostgreSQL database dump complete
--

--
-- PostgreSQL database cluster dump complete
--

"#;

    fn rewrite(script: &mut PgScript, dump: &str) -> String {
        let mut out = Vec::new();
        for line in dump.split_inclusive('\n') {
            match script.line(line.as_bytes()) {
                Some(rewritten) => out.extend(rewritten),
                None => out.extend_from_slice(line.as_bytes()),
            }
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn every_database_is_dropped_with_its_sessions_ended_and_errors_stop_the_restore() {
        let mut script = PgScript::new(160004, "postgres");
        let out = rewrite(&mut script, PG_DUMP);

        for db in ["\"Shop \"\"EU\"\"\"", "app", "template1", "postgres"] {
            assert!(
                out.contains(&format!("\nDROP DATABASE IF EXISTS {db} WITH (FORCE);\n")),
                "{db}\n{out}"
            );
        }
        // The role section, and only it, carries on after an error.
        let lenient = out.find("\\set ON_ERROR_STOP off\n").unwrap();
        let strict = out.find("\\set ON_ERROR_STOP on\n").unwrap();
        assert!(out.find("DROP DATABASE IF EXISTS app WITH").unwrap() < lenient);
        assert!(lenient < out.find("DROP ROLE IF EXISTS app;").unwrap());
        assert!(out.find("ALTER ROLE postgres").unwrap() < strict);
        assert!(strict < out.find("-- Database \"template1\" dump").unwrap());
        assert_eq!(out.matches("\\set ON_ERROR_STOP").count(), 2);
        // psql's own role is neither dropped nor made again; others are.
        assert!(!out.contains("\nDROP ROLE IF EXISTS postgres;\n"));
        assert!(!out.contains("\nCREATE ROLE postgres;\n"));
        assert!(out.contains("\nDROP ROLE IF EXISTS app;\n"));
        assert!(out.contains("\nCREATE ROLE app;\n"));
        assert!(out.contains("\nALTER ROLE postgres WITH SUPERUSER"));
        // A row that reads like a statement is a row.
        assert!(
            out.contains("\n1\tDROP DATABASE IF EXISTS app;\n2\t-- Database \"evil\" dump\n\\.\n")
        );
        assert_eq!(
            script.contents.databases,
            vec![
                ("template1".to_string(), 0),
                ("app".to_string(), 2),
                ("postgres".to_string(), 0),
            ]
        );
    }

    #[test]
    fn a_dump_in_restricted_mode_is_stepped_out_of_with_its_own_key() {
        let dump = PG_DUMP
            .replacen(
                "SET default_transaction_read_only = off;",
                "\\restrict K1\n\nSET default_transaction_read_only = off;",
                1,
            )
            .replacen(
                "--\n-- Databases\n",
                "\\unrestrict K1\n\n--\n-- Databases\n",
                1,
            );
        let mut script = PgScript::new(160010, "postgres");
        let out = rewrite(&mut script, &dump);
        assert!(
            out.contains("\\unrestrict K1\n\\set ON_ERROR_STOP off\n\\restrict K1\nDROP ROLE IF EXISTS app;\n"),
            "{out}"
        );
        // Back to stopping on errors once out of it: no key needed.
        assert!(
            out.contains("\\unrestrict K1\n\n--\n-- Databases\n--\n\n--\n\\set ON_ERROR_STOP on\n-- Database \"template1\" dump"),
            "{out}"
        );
        assert_eq!(out.matches("\\restrict K1").count(), 2);
    }

    #[test]
    fn older_servers_end_the_sessions_just_before_the_drop() {
        let mut script = PgScript::new(120015, "app");
        let out = rewrite(&mut script, PG_DUMP);
        assert!(!out.contains("FORCE"));
        assert!(out.contains(
            "DO $serveros$BEGIN PERFORM pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE datname = 'Shop \"EU\"' AND pid <> pg_catalog.pg_backend_pid(); END$serveros$;\nDROP DATABASE IF EXISTS \"Shop \"\"EU\"\"\";\n"
        ));
        // Connected as app this time: postgres is dropped and made again.
        assert!(!out.contains("\nDROP ROLE IF EXISTS app;\n"));
        assert!(out.contains("\nDROP ROLE IF EXISTS postgres;\n"));
        assert_eq!(dollar_tag("x $serveros$ y"), "$serveros_$");
    }

    #[test]
    fn identifiers_are_read_as_pg_dump_quotes_them() {
        assert_eq!(ident("app;"), Some(("app".into(), ";")));
        assert_eq!(ident("\"My \"\"DB\"\"\";"), Some(("My \"DB\"".into(), ";")));
        assert_eq!(ident("\"unterminated"), None);
        assert_eq!(
            drop_database("DROP DATABASE app;"),
            Some((false, "app".into(), "app"))
        );
        assert_eq!(drop_database("DROP DATABASE IF EXISTS app CASCADE;"), None);
        assert_eq!(role_statement("CREATE ROLE \"Ops\";"), Some("Ops".into()));
        assert_eq!(role_statement("ALTER ROLE app WITH LOGIN;"), None);
        assert_eq!(conninfo_value("it's\\x"), "'it\\'s\\\\x'");
    }

    fn cluster(databases: &[(&str, &str)]) -> Cluster {
        Cluster {
            version: 160004,
            user: "postgres".into(),
            databases: databases
                .iter()
                .map(|(n, o)| (n.to_string(), o.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_restore_passes_only_with_every_database_made_anew_and_its_tables() {
        let dump = DumpContents {
            databases: vec![("app".into(), 2), ("postgres".into(), 0)],
        };
        let before = cluster(&[("app", "16384"), ("postgres", "5")]);
        let tables = BTreeMap::from([("app".to_string(), 2), ("postgres".to_string(), 0)]);

        let replaced = cluster(&[("app", "16500"), ("postgres", "16501")]);
        assert_eq!(
            check_postgres(&dump, &before, &replaced, &tables).unwrap(),
            "restored 2 databases: app (2 tables), postgres"
        );
        // The app held it open and DROP DATABASE failed: same oid.
        let held = cluster(&[("app", "16384"), ("postgres", "16501")]);
        assert!(check_postgres(&dump, &before, &held, &tables)
            .unwrap_err()
            .contains("wasn't replaced"));
        let missing = cluster(&[("postgres", "16501")]);
        assert!(check_postgres(&dump, &before, &missing, &tables)
            .unwrap_err()
            .contains("isn't there"));
        let short = BTreeMap::from([("app".to_string(), 1)]);
        assert!(check_postgres(&dump, &before, &replaced, &short)
            .unwrap_err()
            .contains("1 of the 2 tables"));
        assert!(check_postgres(&DumpContents::default(), &before, &replaced, &tables).is_err());
    }

    #[test]
    fn mysql_dumps_are_counted_and_checked() {
        let dump = "-- MySQL dump 10.13\n--\n-- Current Database: `shop`\n--\n\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop`;\n\nUSE `shop`;\n\n--\n-- Table structure for table `orders`\n--\n\nDROP TABLE IF EXISTS `orders`;\nCREATE TABLE `orders` (\n  `id` int NOT NULL\n);\nINSERT INTO `orders` VALUES (1);\n--\n-- Temporary view structure for view `recent`\n--\n\n--\n-- Current Database: `we``ird`\n--\n\n--\n-- Table structure for table `t`\n--\n";
        let mut scan = MysqlScan::default();
        for line in dump.split_inclusive('\n') {
            assert!(scan.line(line.as_bytes()).is_none());
        }
        assert_eq!(
            scan.contents.databases,
            vec![("shop".to_string(), 1), ("we`ird".to_string(), 1)]
        );
        let counts = table_counts(&[
            "shop\t3".to_string(),
            "we`ird\t1".to_string(),
            "tab\\tbed\t2".to_string(),
        ]);
        assert_eq!(counts.get("tab\tbed"), Some(&2));
        assert_eq!(
            check_mysql(&scan.contents, &counts).unwrap(),
            "restored 2 databases: shop, we`ird"
        );
        let short = table_counts(&["shop\t3".to_string()]);
        assert!(check_mysql(&scan.contents, &short)
            .unwrap_err()
            .contains("we`ird has 0 of the 1 tables"));
    }

    #[test]
    fn a_container_client_is_given_its_arguments_after_the_password() {
        let (program, args) = Mysql::Container { container: "db" }.client(true, &["-N"]);
        assert_eq!(program, "docker");
        assert_eq!(
            args,
            vec![
                "exec",
                "-i",
                "db",
                "sh",
                "-c",
                MYSQL_CLIENT_ARGS,
                "sh",
                "-N"
            ]
        );
        assert!(MYSQL_CLIENT_ARGS.contains("set -- -p\"$P\" \"$@\""));
        assert!(!MYSQL_CLIENT_ARGS.contains('\''));
        let (program, args, run_as) = Postgres::Container {
            container: "pg",
            user: "app",
        }
        .psql(false, &["-c", "x"]);
        assert_eq!(program, "docker");
        assert_eq!(
            args,
            vec!["exec", "pg", "psql", "-X", "-U", "app", "-c", "x"]
        );
        assert_eq!(run_as, None);
    }

    #[tokio::test]
    async fn a_dump_is_fed_whole_through_its_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("postgres.sql");
        std::fs::write(&path, PG_DUMP).unwrap();
        let (mut reader, writer) = tokio::io::duplex(64);
        let feeding = tokio::spawn(feed(path, PgScript::new(160004, "postgres"), writer));
        let mut out = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut out)
            .await
            .unwrap();
        let script = feeding.await.unwrap().unwrap();
        assert!(out.contains("DROP DATABASE IF EXISTS app WITH (FORCE);"));
        assert!(out.ends_with("-- PostgreSQL database cluster dump complete\n--\n\n"));
        assert_eq!(script.contents.databases.len(), 3);
    }
}
