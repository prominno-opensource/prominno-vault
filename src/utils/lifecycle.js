import os from "node:os";

const cleanups = new Set();
let delegate = null;

// Registers a synchronous cleanup to run if the process ends early.
export function onSignalCleanup(task) {
  cleanups.add(task);
  return () => cleanups.delete(task);
}

// While set, signals go to this handler instead of ending the process.
export function delegateSignals(handler) {
  delegate = handler;
  return () => { delegate = null; };
}

export function signalExitCode(signal) {
  return 128 + (os.constants.signals[signal] ?? 1);
}

function runCleanups() {
  for (const task of [...cleanups].reverse()) {
    try { task(); } catch { /* Continue with the remaining cleanups. */ }
  }
  cleanups.clear();
}

function interrupt(signal) {
  if (delegate) return delegate(signal);
  runCleanups();
  process.exit(signalExitCode(signal));
}

const TERMINAL_GONE = new Set(["EBADF", "EIO", "ENXIO", "ENOTTY"]);

export function installSignalHandlers() {
  // A closed terminal must not turn a status message into a crash.
  for (const stream of [process.stdout, process.stderr]) stream.on("error", () => {});
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => interrupt(signal));

  const { stdin } = process;
  if (stdin.isTTY) {
    // Closing the terminal can end stdin before SIGHUP arrives, and readline
    // then throws while resetting a terminal that no longer exists.
    const setRawMode = stdin.setRawMode;
    stdin.setRawMode = function (mode) {
      try {
        return setRawMode.call(this, mode);
      } catch (error) {
        if (!TERMINAL_GONE.has(error.code)) throw error;
        return this;
      }
    };
    stdin.on("error", () => interrupt("SIGHUP"));
    stdin.on("end", () => interrupt("SIGHUP"));
  }

  // Safety net: an unexpected crash must not skip the plaintext cleanup.
  process.on("uncaughtException", error => {
    console.error("Unexpected error:", error);
    interrupt("SIGTERM");
  });
  process.on("exit", runCleanups);
}

export function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code !== "ESRCH";
  }
}
