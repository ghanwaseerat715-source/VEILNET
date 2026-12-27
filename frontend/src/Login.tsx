import { useEffect, useState, type ReactNode } from "react";
import { API_BASE } from "./api";

// Send the login cookie with every API request.
const plainFetch = window.fetch.bind(window);
window.fetch = (input, init) =>
  plainFetch(input, String(input).startsWith(API_BASE) ? { ...init, credentials: "include" } : init);

export default function Login({ children }: { children: ReactNode }) {
  const [state, setState] = useState<"checking" | "login" | "ok">("checking");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    fetch(`${API_BASE}/api/v1/captures?limit=1`)
      .then((r) => setState(r.status === 401 ? "login" : "ok"))
      .catch(() => setState("ok"));
  }, []);

  async function submit() {
    const response = await fetch(`${API_BASE}/api/v1/login`, {
      method: "POST",
      headers: { "X-Password": password },
    });
    if (response.ok) setState("ok");
    else setError("Wrong password.");
  }

  if (state === "ok") return <>{children}</>;
  if (state === "checking") return null;
  return (
    <section className="panel">
      <h2>VEILNET login</h2>
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && submit()} />{" "}
      <button type="button" onClick={submit}>Log in</button>
      {error && <p>{error}</p>}
    </section>
  );
}