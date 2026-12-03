// Labels open pull requests by how much review they still need (CONTRIBUTING.md, "How review works").
//
//   trusted            the author is listed in .github/TRUSTED
//   needs a maintainer it changes a path in .github/MAINTAINER_PATHS and no maintainer has approved it
//   ready to merge     CI and the CLA pass, nothing conflicts, nobody asked for changes, and it has
//                      had the review it needs
//
// The review it needs: a maintainer's approval when it changes a maintainer path. Otherwise a trusted
// author, or an approval from a trusted contributor or a maintainer who isn't the author. An approval
// only counts for the commit it was given on.
//
// The labels are a to-do list for maintainers. They change nothing about who can merge.
//
// It also starts CI that is waiting for approval, for authors a maintainer has given a role on the
// repository (Triage or above), so their pull requests don't wait for someone to press a button.
// Everyone else's CI still waits.

const READY = 'ready to merge';
const MAINTAINER = 'needs a maintainer';
const TRUSTED = 'trusted';
const LABELS = {
  [READY]: { color: '1f883d', description: 'Reviewed and passing. A maintainer can merge it.' },
  [MAINTAINER]: { color: 'd4a72c', description: 'Changes a path only a maintainer signs off.' },
  [TRUSTED]: { color: '0969da', description: 'The author is a trusted contributor.' },
};
// The CI jobs the main branch ruleset requires. Each one's newest run on the commit has to pass.
const CI_CHECKS = [
  'test (ubuntu-24.04)',
  'test (ubuntu-22.04)',
  'tests as root',
  'static build (x86_64-unknown-linux-musl)',
  'static build (aarch64-unknown-linux-musl)',
  'actionlint',
  'zizmor',
];
// Maintainers, by GitHub user id (ids survive renames): liamdevss, HarryServerOS, subwayserveros.
const MAINTAINER_IDS = new Set([213730082, 310306208, 232139384]);

/** The entries of a list file: one per line, # starts a comment. */
function lines(text) {
  return text
    .split('\n')
    .map((line) => line.replace(/#.*/, '').trim())
    .filter(Boolean);
}

/** What a pull request should be labelled, from what is known about it. Pure, so it can be tested. */
function decide({ author, authorId, draft, files, paths, trusted, reviews, headSha, ciOk, claOk, mergeable }) {
  const covered = (file) => paths.some((path) => (path.endsWith('/') ? file.startsWith(path) : file === path));
  const maintainerPath = files.some(covered);

  // Each person's last word. A comment doesn't change it, and a dismissed review is no word at all.
  const last = new Map();
  for (const review of reviews) {
    if (!review.user || review.state === 'COMMENTED' || review.state === 'PENDING') continue;
    last.set(review.user.id, review);
  }
  const standing = [...last.values()].filter((review) => review.user.id !== authorId);
  const approvals = standing.filter((review) => review.state === 'APPROVED' && review.commit_id === headSha);
  const maintainerApproved = approvals.some((review) => MAINTAINER_IDS.has(review.user.id));
  const trustedApproved = approvals.some((review) => trusted.has(review.user.login.toLowerCase()));
  const changesRequested = standing.some(
    (review) =>
      review.state === 'CHANGES_REQUESTED' &&
      (MAINTAINER_IDS.has(review.user.id) || trusted.has(review.user.login.toLowerCase())),
  );

  const trustedAuthor = trusted.has(author.toLowerCase());
  const reviewed = maintainerPath ? maintainerApproved : trustedAuthor || trustedApproved || maintainerApproved;
  const labels = new Set();
  if (trustedAuthor) labels.add(TRUSTED);
  if (draft) return labels;
  if (maintainerPath && !maintainerApproved) labels.add(MAINTAINER);
  if (reviewed && ciOk && claOk && mergeable !== false && !changesRequested) labels.add(READY);
  return labels;
}

// Roles that start CI without a maintainer. Read access alone, which everyone has here, doesn't.
const ROLES = new Set(['triage', 'write', 'maintain', 'admin']);

async function run({ github, context, core, dryRun = false }) {
  const { owner, repo } = context.repo;
  const branch = context.payload.repository?.default_branch ?? 'main';

  async function list(path) {
    const { data } = await github.rest.repos.getContent({ owner, repo, path, ref: branch });
    return lines(Buffer.from(data.content, 'base64').toString('utf8'));
  }
  const trusted = new Set(
    (await list('.github/TRUSTED')).flatMap((line) => {
      const match = /^github:(\S+)$/.exec(line);
      return match ? [match[1].toLowerCase()] : [];
    }),
  );
  const paths = await list('.github/MAINTAINER_PATHS');

  if (!dryRun) {
    for (const [name, label] of Object.entries(LABELS)) {
      try {
        await github.rest.issues.getLabel({ owner, repo, name });
      } catch (error) {
        if (error.status !== 404) throw error;
        await github.rest.issues.createLabel({ owner, repo, name, ...label });
      }
    }
  }

  const roles = new Map();
  /** Whether a maintainer gave this person a role here. Someone with none isn't a collaborator at all. */
  async function hasRole(login) {
    if (!roles.has(login)) {
      try {
        const { data } = await github.rest.repos.getCollaboratorPermissionLevel({ owner, repo, username: login });
        roles.set(login, ROLES.has(data.role_name));
      } catch (error) {
        if (error.status !== 404) throw error;
        roles.set(login, false);
      }
    }
    return roles.get(login);
  }

  // Runs waiting for a maintainer to start them, by the commit they are for.
  const waiting = new Map();
  const held = await github.paginate(github.rest.actions.listWorkflowRunsForRepo, { owner, repo, status: 'action_required', per_page: 100 });
  for (const run of held) {
    waiting.set(run.head_sha, [...(waiting.get(run.head_sha) ?? []), run]);
  }

  const pulls = await github.paginate(github.rest.pulls.list, { owner, repo, state: 'open', per_page: 100 });
  for (const listed of pulls) {
    const number = listed.number;
    // The list doesn't say whether a pull request conflicts; one read does.
    const { data: pr } = await github.rest.pulls.get({ owner, repo, pull_number: number });
    const changed = await github.paginate(github.rest.pulls.listFiles, { owner, repo, pull_number: number, per_page: 100 });
    // A renamed file counts under both names, so moving a file out of a maintainer path is one too.
    const files = changed.flatMap((file) => [file.filename, file.previous_filename].filter(Boolean));
    const reviews = await github.paginate(github.rest.pulls.listReviews, { owner, repo, pull_number: number, per_page: 100 });
    const checks = await github.paginate(github.rest.checks.listForRef, { owner, repo, ref: pr.head.sha, per_page: 100 });
    const { data: status } = await github.rest.repos.getCombinedStatusForRef({ owner, repo, ref: pr.head.sha, per_page: 100 });

    // The newest run of each required job on this commit, from GitHub Actions only.
    const newest = new Map();
    for (const run of checks.filter((run) => run.app?.slug === 'github-actions').sort((a, b) => a.id - b.id)) {
      newest.set(run.name, run);
    }
    const want = decide({
      author: pr.user.login,
      authorId: pr.user.id,
      draft: pr.draft,
      files,
      paths,
      trusted,
      reviews,
      headSha: pr.head.sha,
      ciOk: CI_CHECKS.every((name) => newest.get(name)?.conclusion === 'success'),
      claOk: status.statuses.some((s) => s.context === 'cla' && s.state === 'success'),
      mergeable: pr.mergeable,
    });

    // Only a run from the author's own push: someone else pushing to their branch still waits.
    const start = (waiting.get(pr.head.sha) ?? []).filter((run) => run.event === 'pull_request' && run.actor?.id === pr.user.id);
    if (start.length && (await hasRole(pr.user.login))) {
      for (const run of start) {
        core.info(`#${number} by ${pr.user.login}: starting ${run.name} (run ${run.id})`);
        if (!dryRun) await github.rest.actions.approveWorkflowRun({ owner, repo, run_id: run.id });
      }
    }

    const have = new Set(pr.labels.map((label) => label.name).filter((name) => name in LABELS));
    const add = [...want].filter((name) => !have.has(name));
    const remove = [...have].filter((name) => !want.has(name));
    core.info(`#${number} by ${pr.user.login}: ${[...want].join(', ') || 'no labels'}${add.length || remove.length ? ` (add: ${add.join(', ') || 'none'}; remove: ${remove.join(', ') || 'none'})` : ''}`);
    if (dryRun) continue;
    if (add.length) await github.rest.issues.addLabels({ owner, repo, issue_number: number, labels: add });
    for (const name of remove) {
      try {
        await github.rest.issues.removeLabel({ owner, repo, issue_number: number, name });
      } catch (error) {
        if (error.status !== 404) throw error;
      }
    }
  }
}

module.exports = { run, decide, lines, READY, MAINTAINER, TRUSTED };
