import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, AuthError } from "./api";
import { AppPage, AppsPage } from "./components/Apps";
import { BasePage, BasesPage } from "./components/Bases";
import { Sidebar, TopBar } from "./components/Chrome";
import { CvesPage } from "./components/Cves";
import { Overview } from "./components/Overview";
import type { Status, Summary } from "./types";
import { parseRoute, type Route } from "./util";

function Login({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [err, setErr] = useState("");
  // null until the server has said whether single sign-on is on: with SSO the token form is not shown
  const [sso, setSso] = useState<boolean | null>(null);
  const [ssoUrl, setSsoUrl] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/login-info", { credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        setSso(!!(d && d.sso));
        setSsoUrl(d && typeof d.sso_url === "string" ? d.sso_url : null);
      })
      .catch(() => setSso(false));
  }, []);
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api("login", { method: "POST", body: { token } });
      onDone();
    } catch {
      setErr("Wrong access token.");
    }
  }
  return (
    <form className="login" onSubmit={submit}>
      <div className="brand"><img src="/favicon.svg" alt="" width={22} /> vulnboard</div>
      {sso === false && (
        <>
          <p className="muted">Paste the access token (printed at start-up, or in the vulnboard secret).</p>
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoFocus aria-label="Access token" />
          {err && <p className="errors">{err}</p>}
          <button className="btn primary" type="submit">Sign in</button>
        </>
      )}
      {sso && ssoUrl && <a className="btn primary" href={ssoUrl}>Sign in with single sign-on</a>}
    </form>
  );
}

export default function App() {
  const [route, setRoute] = useState<Route>(parseRoute(location.hash));
  const [status, setStatus] = useState<Status | null>(null);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [auth, setAuth] = useState(true);
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    try {
      const [st, s] = await Promise.all([api<Status>("status"), api<Summary>("summary")]);
      setStatus(st);
      setSummary(s.ready ? s : null);
      setAuth(true);
      setErr("");
    } catch (e) {
      if (e instanceof AuthError) setAuth(false);
      else setErr((e as Error).message);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 30000);
    const onHash = () => {
      setRoute(parseRoute(location.hash));
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onHash);
    return () => {
      clearInterval(t);
      window.removeEventListener("hashchange", onHash);
    };
  }, [load]);

  async function rescan() {
    await api("scan", { method: "POST" });
    setTimeout(load, 1500);
  }

  if (!auth) return <Login onDone={load} />;
  let page;
  if (!summary) page = <p className="muted">{err || (status ? "The first scan is running; this page refreshes by itself." : "Loading…")}</p>;
  else if (route.page === "bases") page = <BasesPage s={summary} />;
  else if (route.page === "base") page = <BasePage name={route.name} status={status} />;
  else if (route.page === "apps") page = <AppsPage s={summary} />;
  else if (route.page === "app") page = <AppPage appKey={route.key} status={status} sla={summary.sla_days} />;
  else if (route.page === "cves") page = <CvesPage s={summary} />;
  else page = <Overview s={summary} />;

  return (
    <>
      <TopBar st={status} onRescan={rescan} />
      <div className="layout">
        <Sidebar s={summary} route={route} />
        <main>{page}</main>
      </div>
    </>
  );
}
