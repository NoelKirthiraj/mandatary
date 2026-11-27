// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
//
// Approver console. An approver signs in with their key, reviews each escalation with its full
// context (mandate, proposed call, the agent's rationale, the policy evaluation, the evidence so
// far and the state change it would make) and signs a decision. They can also kill the task.
import { useCallback, useEffect, useState } from "react";
import { type Approval, ApiError, type Session, decide, getApproval, kill, listQueue } from "./api";
import { importApproverKey } from "./signing";

const POLL_MS = 3000;

function describe(error: unknown): string {
  if (error instanceof ApiError) return `${error.rule}: ${error.message}`;
  return error instanceof Error ? error.message : String(error);
}

function SignIn({ onSignedIn }: { onSignedIn: (s: Session) => void }) {
  const [sub, setSub] = useState("");
  const [keyText, setKeyText] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    try {
      const approver = await importApproverKey(JSON.parse(keyText) as JsonWebKey);
      const session = { sub: sub.trim(), approver };
      await listQueue(session); // proves the key is registered for this approver
      setKeyText("");
      onSignedIn(session);
    } catch (e) {
      setError(e instanceof SyntaxError ? "The key is not valid JSON." : describe(e));
    }
  };

  return (
    <form className="panel sign-in" onSubmit={submit}>
      <h2>Sign in as an approver</h2>
      <p className="muted">
        Your private key signs each decision in this browser. It is held in memory for this session only and is
        never sent to the gateway.
      </p>
      <label>
        Approver identifier
        <input data-testid="approver-sub" value={sub} onChange={(e) => setSub(e.target.value)} required />
      </label>
      <label>
        Private key (JWK)
        <textarea
          data-testid="approver-key"
          value={keyText}
          onChange={(e) => setKeyText(e.target.value)}
          rows={6}
          spellCheck={false}
          required
        />
      </label>
      {error && <p className="error">{error}</p>}
      <button data-testid="sign-in" type="submit">
        Sign in
      </button>
    </form>
  );
}

function Queue({ items, selected, onSelect }: { items: Approval[]; selected?: string; onSelect: (id: string) => void }) {
  return (
    <section className="panel queue" data-testid="queue">
      <h2>Awaiting decision</h2>
      {items.length === 0 && <p className="muted">Nothing is waiting for you.</p>}
      <ul>
        {items.map((a) => (
          <li key={a.approval_id}>
            <button
              data-testid={`approval-${a.approval_id}`}
              className={a.approval_id === selected ? "item selected" : "item"}
              onClick={() => onSelect(a.approval_id)}
            >
              <span className="tool">{a.action.tool}</span>
              <span className="badge">Tier {a.tier}</span>
              <span className="muted small">{a.agent.display_name}</span>
              <span className="muted small">Due {new Date(a.expires_at).toLocaleTimeString("en-CA")}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="row">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Detail({ session, id, onChanged }: { session: Session; id: string; onChanged: () => void }) {
  const [entry, setEntry] = useState<Approval | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("");

  const load = useCallback(async () => {
    try {
      setEntry(await getApproval(session, id));
      setError(null);
    } catch (e) {
      setError(describe(e));
    }
  }, [session, id]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      await load();
      onChanged();
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  if (!entry) return <section className="panel">{error ? <p className="error">{error}</p> : "Loading…"}</section>;
  const p = entry.projection;
  const pending = entry.status === "pending";
  return (
    <section className="panel detail" data-testid="approval-detail">
      <header>
        <h2>{entry.action.tool}</h2>
        <span className={`status ${entry.status}`} data-testid="approval-status">
          {entry.status}
        </span>
      </header>
      <dl>
        <Row label="Agent">
          {entry.agent.display_name} <span className="muted">({entry.agent.risk_tier})</span>
        </Row>
        <Row label="Owner">{entry.agent.owner}</Row>
        <Row label="Principal">{entry.mandate.principal.sub}</Row>
        <Row label="Mandate">{entry.mandate.outcome}</Row>
        <Row label="Agent's rationale">{entry.rationale ?? <span className="muted">None given</span>}</Row>
        <Row label="Arguments">
          <pre>{JSON.stringify(entry.action.args, null, 2)}</pre>
        </Row>
        <Row label="Policy">
          <strong>{entry.decision.result}</strong> by {entry.decision.rules_fired.join(", ")}{" "}
          <span className="muted small">({entry.decision.policy_version})</span>
        </Row>
        <Row label="If approved">
          <table>
            <tbody>
              <tr>
                <td>Spend (CAD)</td>
                <td>
                  {p.spend_cad.before} → {p.spend_cad.after}
                </td>
                <td className="muted">limit {p.spend_cad.limit ?? "none"}</td>
              </tr>
              <tr>
                <td>State changes</td>
                <td>
                  {p.state_changes.before} → {p.state_changes.after}
                </td>
                <td className="muted">limit {p.state_changes.limit ?? "none"}</td>
              </tr>
              <tr>
                <td>Calls</td>
                <td>
                  {p.calls.before} → {p.calls.after}
                </td>
                <td className="muted">limit {p.calls.limit ?? "none"}</td>
              </tr>
            </tbody>
          </table>
        </Row>
        <Row label="Deadline">
          {new Date(entry.expires_at).toLocaleString("en-CA")}{" "}
          <span className="muted">(tier {entry.tier}; denied if unanswered)</span>
        </Row>
        <Row label="Evidence so far">
          <ol className="evidence">
            {(entry.evidence ?? []).map((e) => (
              <li key={e.seq}>
                <code>{e.type}</code> {e.action?.tool ?? ""}{" "}
                {e.decision && <span className="muted">{`${e.decision.result} ${e.decision.rules_fired.join(",")}`}</span>}
                {e.approval && <span className="muted">{`${e.approval.result} by ${e.approval.approver}`}</span>}
              </li>
            ))}
          </ol>
        </Row>
      </dl>
      {error && <p className="error">{error}</p>}
      {pending && (
        <div className="actions">
          <button data-testid="approve" disabled={busy} onClick={() => act(() => decide(session, entry, "approved"))}>
            Approve and sign
          </button>
          <button
            data-testid="reject"
            className="secondary"
            disabled={busy}
            onClick={() => act(() => decide(session, entry, "rejected"))}
          >
            Reject and sign
          </button>
        </div>
      )}
      {pending && (
        <div className="kill">
          <label>
            Stop the whole task
            <input
              data-testid="kill-reason"
              placeholder="Reason (recorded in the evidence log)"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <button
            data-testid="kill"
            className="danger"
            disabled={busy || reason.trim() === ""}
            onClick={() => act(() => kill(session, entry.corr_id, reason.trim()))}
          >
            Kill task
          </button>
        </div>
      )}
    </section>
  );
}

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [items, setItems] = useState<Approval[]>([]);
  const [selected, setSelected] = useState<string | undefined>();
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!session) return;
    try {
      setItems(await listQueue(session));
      setError(null);
    } catch (e) {
      setError(describe(e));
    }
  }, [session]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return (
    <main>
      <header className="top">
        <h1>Mandatary</h1>
        <span className="muted">Approver console</span>
        {session && (
          <span className="who">
            {session.sub}{" "}
            <button className="link" onClick={() => setSession(null)}>
              Sign out
            </button>
          </span>
        )}
      </header>
      {!session && <SignIn onSignedIn={setSession} />}
      {session && (
        <div className="layout">
          <Queue items={items} selected={selected} onSelect={setSelected} />
          {selected ? (
            <Detail key={selected} session={session} id={selected} onChanged={refresh} />
          ) : (
            <section className="panel muted">Select an approval to review it.</section>
          )}
        </div>
      )}
      {error && <p className="error">{error}</p>}
    </main>
  );
}
