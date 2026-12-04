"use client";

import { useState, type FormEvent } from "react";
import { Button, Card, Input } from "../ui/primitives";
import { AsyncBoundary } from "../shared/async-boundary";
import { notifySessionChange, workspaceFailure, workspaceRequest } from "../../src/workspace";

export function LoginForm() {
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setPending(true);
    const form = event.currentTarget;
    const values = new FormData(form);
    try {
      await workspaceRequest("auth/login", { method: "POST", body: {
        email: String(values.get("email")), password: String(values.get("password")),
      } });
      form.reset();
      notifySessionChange();
      window.location.replace("/applications");
    } catch (cause) {
      setError(workspaceFailure(cause));
      setPending(false);
    }
  }
  return <Card className="login-card">
    <h1>Sign in</h1>
    <p>Access your organization’s application registry.</p>
    <form className="workspace-form" method="post" onSubmit={signIn}>
      <label>Email<Input name="email" type="email" autoComplete="username" maxLength={254} required /></label>
      <label>Password<Input name="password" type="password" autoComplete="current-password" maxLength={256} required /></label>
      {error && <AsyncBoundary status="failed" message={error} />}
      <Button type="submit" className="primary-button" disabled={pending}>{pending ? "Signing in…" : "Sign in"}</Button>
    </form>
  </Card>;
}
