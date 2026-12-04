"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import type { ComponentProps, ReactNode } from "react";
import { Button } from "./primitives";

export { Root as DialogRoot, Trigger as DialogTrigger } from "@radix-ui/react-dialog";

type DialogPanelProps = ComponentProps<typeof Dialog.Content> & {
  heading: string;
  description: string;
  children: ReactNode;
};

export function DialogPanel({ heading, description, children, className = "", ...props }: DialogPanelProps) {
  return (
    <Dialog.Portal>
      <Dialog.Overlay className="dialog-overlay" />
      <Dialog.Content className={`dialog-panel ${className}`} {...props}>
        <div className="dialog-heading">
          <Dialog.Title>{heading}</Dialog.Title>
          <Dialog.Close asChild>
            <Button className="icon-button" aria-label="Close dialog"><X aria-hidden="true" size={18} /></Button>
          </Dialog.Close>
        </div>
        <Dialog.Description>{description}</Dialog.Description>
        {children}
      </Dialog.Content>
    </Dialog.Portal>
  );
}
