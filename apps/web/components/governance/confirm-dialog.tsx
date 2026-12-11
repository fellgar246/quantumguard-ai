"use client";

import { useEffect, useId, useRef, type ReactNode } from "react";
import { Button } from "../ui/primitives";

/**
 * Modal confirmation that starts on Cancel and returns focus to the control that opened it.
 */
export function ConfirmDialog({ open, title, confirmLabel, destructive = false, busy, onConfirm, onClose, children }: {
  open: boolean; title: string; confirmLabel: string; destructive?: boolean; busy: boolean;
  onConfirm: () => void; onClose: () => void; children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const bodyId = useId();

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) {
      opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      element.showModal();
      cancel.current?.focus();
    } else if (!open && element.open) {
      element.close();
    }
  }, [open]);

  function closed() {
    onClose();
    const target = opener.current;
    opener.current = null;
    if (target?.isConnected && !target.hasAttribute("disabled")) target.focus();
  }

  return <dialog ref={dialog} className="confirm-dialog" aria-labelledby={titleId} aria-describedby={bodyId}
    onClose={closed} onCancel={(event) => { if (busy) event.preventDefault(); }}>
    <h2 id={titleId}>{title}</h2>
    <div id={bodyId}>{children}</div>
    <div className="confirm-actions">
      <Button ref={cancel} onClick={() => dialog.current?.close()} disabled={busy}>Cancel</Button>
      <Button className={destructive ? "destructive-button" : "primary-button"} onClick={onConfirm} disabled={busy}>
        {busy ? "Submitting…" : confirmLabel}
      </Button>
    </div>
  </dialog>;
}
