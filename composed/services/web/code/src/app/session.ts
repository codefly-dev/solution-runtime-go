"use client";

import { useEffect, useState } from "react";

import { currentEdgeSession, edgeSignInLocation, endEdgeSession } from "@codefly-dev/authority-client/edge-session";
import type { EdgeSession as Session } from "@codefly-dev/authority-client/edge-session";

export type { EdgeInstallation as Installation, EdgeSession as Session } from "@codefly-dev/authority-client/edge-session";

export type SessionState =
  | { status: "loading" }
  | { status: "signed-in"; session: Session }
  | { status: "error"; reason: string };

/** The sign-in page is the EDGE'S, never a route of this app. */
export { edgeSignInLocation as signInLocation };

/** Whether the person may use this solution: the edge's session names an installation of it. */
export function installed(session: Pick<Session, "installations">): boolean {
  return session.installations.some((installation) => installation.target === "codefly-base");
}

/**
 * The module edge the page calls modules through: this solution's
 * installation's, which issues each call through the solution's bindings with
 * the person's role on it. Never the session's own moduleApiBase: that is the
 * person on their own session, where an owner-aware module refuses an
 * organisation role ("reach it through a role on the installation that owns
 * it"). Undefined when the installation names none, which the page reports.
 */
export function pageModuleApiBase(session: Pick<Session, "installations">): string | undefined {
  return session.installations.find((installation) => installation.target === "codefly-base")?.moduleApiBase;
}

/** Why the edge's session names no installation, in the authority's own words. */
export function refusal(session: Pick<Session, "refused">): string | undefined {
  return session.refused["codefly-base"];
}

export function useSession(): SessionState {
  const [state, setState] = useState<SessionState>({ status: "loading" });
  useEffect(() => {
    const abort = new AbortController();
    currentEdgeSession(abort.signal)
      .then((session) => {
        if (abort.signal.aborted) return;
        if (session === null) {
          window.location.assign(edgeSignInLocation(window.location.pathname, window.location.search));
        } else {
          setState({ status: "signed-in", session });
        }
      })
      .catch((cause) => {
        if (!abort.signal.aborted) setState({ status: "error", reason: String(cause) });
      });
    return () => abort.abort();
  }, []);
  return state;
}

export async function signOut(): Promise<void> {
  await endEdgeSession();
  window.location.assign("/");
}
