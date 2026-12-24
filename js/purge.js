// Exact commands to take a leaked value out of a Git repository's history.
// Plain functions, so the page, the bridge and the tests share them.

const SAFE_PATH = /^[A-Za-z0-9._\-/@+ ]{1,200}$/;
const SAFE_BRANCH = /^[A-Za-z0-9._\-/]{1,100}$/;

/**
 * Quote a path for a POSIX shell.
 */
function shellQuote(text) {
  return `'${text.replace(/'/g, "'\\''")}'`;
}

/**
 * Build the cleanup recipe.
 *
 * :param input: {mode, paths, branch, tool, public}
 *   mode   "remove_files" deletes whole files from every commit, "replace_text" keeps the
 *          files and replaces only the leaked values (listed in replacements.txt).
 *   paths  repository paths of the files, for remove_files.
 *   branch the default branch, such as main.
 *   tool   "filter-repo" (default) or "bfg".
 *   public whether the repository is public, which adds the cache step.
 * :return: {ok: true, steps: [...]} or {ok: false, reason}.
 */
export function purgeRecipe(input = {}) {
  const mode = input.mode === "replace_text" ? "replace_text" : input.mode === "remove_files" ? "remove_files" : null;
  if (!mode) {
    return { ok: false, reason: "Say whether to remove whole files (remove_files) or only replace the leaked values (replace_text)." };
  }
  const branch = (input.branch || "main").trim();
  if (!SAFE_BRANCH.test(branch)) {
    return { ok: false, reason: "The branch name has characters Spillkit won't put in a command. Use letters, digits, dot, dash, underscore and slash." };
  }
  const paths = Array.isArray(input.paths) ? input.paths.map((p) => String(p).trim().replace(/^\.?\//, "")).filter(Boolean) : [];
  if (mode === "remove_files") {
    if (!paths.length) {
      return { ok: false, reason: "Give the path of each file to remove, as it is in the repository, such as config/.env." };
    }
    const bad = paths.find((p) => !SAFE_PATH.test(p) || p.includes(".."));
    if (bad !== undefined) {
      return { ok: false, reason: `The path "${bad.slice(0, 60)}" has characters Spillkit won't put in a command.` };
    }
  }
  const tool = input.tool === "bfg" ? "bfg" : "filter-repo";
  const steps = [];
  steps.push({
    title: "Revoke the key first",
    why: "Rewriting history takes time and copies already exist. The key must be dead before you start.",
    commands: [],
  });
  steps.push({
    title: "Work in a fresh copy",
    why: tool === "bfg"
      ? "BFG works on a bare mirror clone, which has every branch and tag."
      : "git filter-repo refuses to run on a clone with local changes, and a fresh clone keeps your working copy safe.",
    commands: tool === "bfg"
      ? ["git clone --mirror <your-repository-url> repo-mirror.git", "cd repo-mirror.git"]
      : ["pip install git-filter-repo", "git clone <your-repository-url> repo-clean", "cd repo-clean"],
  });
  if (mode === "remove_files") {
    steps.push({
      title: paths.length === 1 ? "Remove the file from every commit" : "Remove the files from every commit",
      why: "This deletes them from all history. Your current copy of the file, outside this clone, is not touched.",
      commands: tool === "bfg"
        ? paths.map((p) => `bfg --delete-files ${shellQuote(p.split("/").pop())}`)
        : [`git filter-repo --invert-paths ${paths.map((p) => `--path ${shellQuote(p)}`).join(" ")}`],
    });
    if (tool === "bfg") {
      steps[steps.length - 1].why += " BFG matches file names, not paths, and leaves the latest commit alone: delete the file in a normal commit first.";
    }
  } else {
    steps.push({
      title: "Replace the leaked values in every commit",
      why: "replacements.txt lists each value to remove, one per line. Download it from Spillkit's page: it is made in your browser and is never shown to the assistant. Delete it when you are done.",
      commands: tool === "bfg"
        ? ["bfg --replace-text ../replacements.txt"]
        : ["git filter-repo --replace-text ../replacements.txt"],
    });
  }
  if (tool === "bfg") {
    steps.push({
      title: "Drop the old objects",
      why: "BFG rewrites commits; git still keeps the old ones until they are pruned.",
      commands: ["git reflog expire --expire=now --all", "git gc --prune=now --aggressive"],
    });
  } else {
    steps.push({
      title: "Add the remote back",
      why: "git filter-repo removes the origin remote so you can't push by accident.",
      commands: ["git remote add origin <your-repository-url>"],
    });
  }
  steps.push({
    title: "Check that it is gone",
    why: mode === "remove_files" ? "This should print nothing." : "Search for the last characters Spillkit showed for the key. This should print nothing.",
    commands: mode === "remove_files"
      ? [`git log --all --oneline -- ${paths.map(shellQuote).join(" ")}`]
      : ["git log --all -p | grep -c '<last characters of the key>'"],
  });
  steps.push({
    title: "Force-push every branch and tag",
    why: `${tool === "bfg" ? "A mirror clone pushes every ref, rewritten ones included. " : ""}If ${branch} is protected, allow force pushes for this push only, then turn protection back on.`,
    commands: tool === "bfg" ? ["git push"] : ["git push origin --force --all", "git push origin --force --tags"],
  });
  steps.push({
    title: "Tell everyone with a clone",
    why: "An old clone pushed again brings the key back. Collaborators should re-clone instead of pulling.",
    commands: [],
  });
  if (input.public) {
    steps.push({
      title: "Ask GitHub to remove cached views",
      why: "Forks, pull requests and cached commit pages keep the old commits. GitHub Support can remove cached views and pull request references.",
      commands: [],
      link: "https://docs.github.com/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
    });
  }
  return { ok: true, mode, tool, branch, paths, steps };
}
