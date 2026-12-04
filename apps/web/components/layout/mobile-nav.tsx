"use client";

import { Menu } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button } from "../ui/primitives";
import { DialogPanel, DialogRoot, DialogTrigger } from "../ui/dialog";

export function MobileNav({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <DialogRoot open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button className="icon-button mobile-nav-trigger" aria-label="Open workspace navigation">
          <Menu aria-hidden="true" size={20} />
        </Button>
      </DialogTrigger>
      <DialogPanel className="navigation-sheet" heading="Workspace navigation" description="Available and planned workspace routes.">
        <div onClick={(event) => {
          if (event.target instanceof Element && event.target.closest("a")) setOpen(false);
        }}>{children}</div>
      </DialogPanel>
    </DialogRoot>
  );
}
