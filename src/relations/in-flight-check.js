/**
 * A subproblem of a check that is still being worked out. It stands in the
 * decision memo until it settles, so concurrent checks on one memo (the
 * resources of a batch, the candidates of `lookupResources`) wait for each
 * other's work instead of repeating it.
 *
 * On cyclic data a computation could end up waiting for itself. One subproblem
 * is evaluated sequentially, so a record waits on at most one other
 * (`waitingOn`) and the records form chains. Before waiting on a record its
 * chain is followed: when it leads back to the waiter, the waiter computes the
 * subproblem itself, and the depth guard ends the recursion. Every wait is
 * checked like this, so there is never a cycle and never a deadlock.
 */
class InFlightCheck {
  promise = null;

  waitingOn = null;
}

// A chain is no longer than the unfinished subproblems. Past this something is
// wrong: compute rather than wait.
const MAX_WAIT_CHAIN = 100_000;

const waitWouldCycle = (target, waiter) => {
  let steps = 0;
  for (let record = target; record !== null; record = record.waitingOn) {
    steps++;
    if (record === waiter || steps > MAX_WAIT_CHAIN) return true;
  }
  return false;
};

module.exports = { InFlightCheck, waitWouldCycle };
