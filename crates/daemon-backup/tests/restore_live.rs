//! Restores into real database containers, with the app still connected:
//! `SERVEROS_LIVE_DOCKER=1 cargo test -p daemon-backup --test restore_live
//! -- --ignored --nocapture`. Needs Docker; pulls postgres:16, postgres:12
//! and mysql:8.4 if missing. Leaves nothing behind.

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use daemon_backup::load::{self, Mysql, Postgres};
use daemon_jobs::Progress;
use daemon_state::State;
use tokio::sync::watch;

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string(),
    )
}

fn sh(script: &str) -> (bool, String) {
    let out = Command::new("sh").args(["-c", script]).output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string(),
    )
}

struct Gone(String);

impl Drop for Gone {
    fn drop(&mut self) {
        docker(&["rm", "-f", "-v", &self.0]);
    }
}

fn job_progress(state: &Arc<State>) -> (Progress, uuid::Uuid) {
    let id = uuid::Uuid::new_v4();
    state.record_job(id, "test", "restore", "{}").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    (Progress::new(id, Arc::clone(state), tx, vec![]), id)
}

fn wait_for(what: &str, check: impl Fn() -> bool) {
    for _ in 0..120 {
        if check() {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    panic!("{what} never came up");
}

fn psql(container: &str, db: &str, sql: &str) -> String {
    let (ok, out) = docker(&[
        "exec", container, "psql", "-X", "-U", "app", "-d", db, "-tA", "-c", sql,
    ]);
    assert!(ok, "{sql}: {out}");
    out
}

async fn postgres_restores_with_the_app_connected(image: &str) {
    let name = format!(
        "sos-restore-pg-{}-{}",
        image.replace([':', '.'], "-"),
        std::process::id()
    );
    let _gone = Gone(name.clone());
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "-e",
        "POSTGRES_USER=app",
        "-e",
        "POSTGRES_PASSWORD=x",
        "-e",
        "POSTGRES_DB=shop",
        image,
    ]);
    assert!(ok, "{out}");
    wait_for("postgres", || {
        docker(&[
            "exec", &name, "psql", "-U", "app", "-d", "shop", "-c", "select 1",
        ])
        .0
    });
    psql(
        &name,
        "shop",
        "CREATE TABLE orders (id int PRIMARY KEY, note text); INSERT INTO orders SELECT g, 'order ' || g FROM generate_series(1, 50) g; CREATE TABLE users (id int);",
    );
    psql(&name, "postgres", "CREATE DATABASE \"Shop EU\" OWNER app");
    psql(&name, "Shop EU", "CREATE TABLE stock (id int)");

    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("postgres.sql");
    let (ok, out) = sh(&format!(
        "docker exec {name} pg_dumpall -U app --clean --if-exists > '{}'",
        dump.display()
    ));
    assert!(ok, "{out}");

    // After the backup: rows added, a table dropped.
    psql(
        &name,
        "shop",
        "INSERT INTO orders SELECT g, 'later' FROM generate_series(51, 80) g; DROP TABLE users;",
    );
    // The app, still connected to its database, and busy.
    let (ok, out) = docker(&[
        "exec",
        "-d",
        &name,
        "psql",
        "-U",
        "app",
        "-d",
        "shop",
        "-c",
        "BEGIN; LOCK TABLE orders; SELECT pg_sleep(600);",
    ]);
    assert!(ok, "{out}");
    wait_for("the app's session", || {
        psql(
            &name,
            "postgres",
            "SELECT count(*) FROM pg_stat_activity WHERE datname = 'shop' AND query LIKE '%pg_sleep%'",
        ) == "1"
    });

    let state = Arc::new(State::in_memory().unwrap());
    let (progress, id) = job_progress(&state);
    let (_tx, mut cancel) = watch::channel(false);
    let server = Postgres::Container {
        container: &name,
        user: "app",
    };
    let result = load::load_postgres(server, &dump, &mut cancel, &progress).await;
    progress.flush().await;
    let log = state.job(id).unwrap().unwrap().log;
    println!("{image}:\n{log}");
    result.unwrap_or_else(|f| panic!("{f:?}\n{log}"));

    assert_eq!(psql(&name, "shop", "SELECT count(*) FROM orders"), "50");
    assert_eq!(
        psql(
            &name,
            "shop",
            "SELECT count(*) FROM pg_tables WHERE tablename = 'users'"
        ),
        "1"
    );
    assert_eq!(
        psql(
            &name,
            "Shop EU",
            "SELECT count(*) FROM pg_tables WHERE tablename = 'stock'"
        ),
        "1"
    );
    assert!(log.contains("restored 4 databases"), "{log}");

    // A dump with an error in a database's part fails the restore.
    let broken = dir.path().join("broken.sql");
    let text = std::fs::read_to_string(&dump).unwrap().replacen(
        "CREATE TABLE public.orders (",
        "CREATE TABLE public.orders (no_such_type_here nope,",
        1,
    );
    std::fs::write(&broken, text).unwrap();
    let (progress, id) = job_progress(&state);
    let failed = load::load_postgres(server, &broken, &mut cancel, &progress).await;
    progress.flush().await;
    let log = state.job(id).unwrap().unwrap().log;
    let failure = failed.expect_err("a broken dump restored");
    assert!(
        failure.message.contains("psql exited"),
        "{failure:?}\n{log}"
    );
}

#[tokio::test]
#[ignore]
async fn postgres_16_restores_with_the_app_connected_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    postgres_restores_with_the_app_connected("postgres:16").await;
}

#[tokio::test]
#[ignore]
async fn postgres_12_restores_with_the_app_connected_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    postgres_restores_with_the_app_connected("postgres:12").await;
}

#[tokio::test]
#[ignore]
async fn mysql_restores_with_the_app_holding_a_table_on_a_real_docker() {
    if std::env::var("SERVEROS_LIVE_DOCKER").is_err() {
        return;
    }
    let name = format!("sos-restore-my-{}", std::process::id());
    let _gone = Gone(name.clone());
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "-e",
        "MYSQL_ROOT_PASSWORD=x",
        "-e",
        "MYSQL_DATABASE=shop",
        "mysql:8.4",
    ]);
    assert!(ok, "{out}");
    let mysql = |sql: &str| {
        let (ok, out) = docker(&[
            "exec", &name, "mysql", "-uroot", "-px", "-N", "-B", "-e", sql,
        ]);
        assert!(ok, "{sql}: {out}");
        out.lines()
            .filter(|l| !l.contains("Using a password"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    wait_for("mysql", || {
        docker(&["exec", &name, "mysql", "-uroot", "-px", "-e", "select 1"]).0
    });
    mysql("CREATE TABLE shop.orders (id int PRIMARY KEY); INSERT INTO shop.orders VALUES (1),(2),(3); CREATE TABLE shop.users (id int);");

    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("mysql.sql");
    let (ok, out) = sh(&format!(
        "docker exec {name} sh -c '{}' > '{}'",
        daemon_backup::snapshot::MYSQL_DUMP,
        dump.display()
    ));
    assert!(ok, "{out}");

    mysql("INSERT INTO shop.orders VALUES (4),(5); DROP TABLE shop.users;");
    // The app, in the middle of a transaction on orders: until it ends,
    // dropping the table waits.
    let (ok, out) = docker(&[
        "exec",
        "-d",
        &name,
        "mysql",
        "-uroot",
        "-px",
        "-e",
        "START TRANSACTION; SELECT * FROM shop.orders; SELECT SLEEP(600);",
    ]);
    assert!(ok, "{out}");
    wait_for("the app's session", || {
        mysql("SELECT COUNT(*) FROM information_schema.processlist WHERE info LIKE 'SELECT SLEEP%'")
            == "1"
    });

    let state = Arc::new(State::in_memory().unwrap());
    let (progress, id) = job_progress(&state);
    let (_tx, mut cancel) = watch::channel(false);
    let started = std::time::Instant::now();
    let result = load::load_mysql(
        Mysql::Container { container: &name },
        &dump,
        &mut cancel,
        &progress,
    )
    .await;
    progress.flush().await;
    let log = state.job(id).unwrap().unwrap().log;
    println!("mysql:\n{log}");
    result.unwrap_or_else(|f| panic!("{f:?}\n{log}"));
    assert!(started.elapsed() < Duration::from_secs(100), "{log}");
    assert_eq!(mysql("SELECT COUNT(*) FROM shop.orders"), "3");
    assert_eq!(
        mysql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'shop' AND table_name = 'users'"),
        "1"
    );
    assert!(log.contains("ending 1 other session"), "{log}");

    // An error part way fails it: the client never carries on past one.
    let broken = dir.path().join("broken.sql");
    let text = std::fs::read_to_string(&dump).unwrap().replacen(
        "CREATE TABLE `orders` (",
        "CREATE TABLE `orders` ( nope nope,",
        1,
    );
    std::fs::write(&broken, text).unwrap();
    let (progress, _) = job_progress(&state);
    let failed = load::load_mysql(
        Mysql::Container { container: &name },
        &broken,
        &mut cancel,
        &progress,
    )
    .await;
    assert!(failed
        .expect_err("a broken dump restored")
        .message
        .contains("mysql exited"));
}
