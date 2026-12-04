"use client";

import { Moon, Sun } from "lucide-react";
import { useSyncExternalStore } from "react";
import { Button } from "../ui/primitives";

const themeChange = "qg-theme-change";

function subscribe(callback: () => void) {
  window.addEventListener(themeChange, callback);
  return () => window.removeEventListener(themeChange, callback);
}

function darkTheme() {
  return document.documentElement.dataset.theme === "dark";
}

export function ThemeToggle() {
  const dark = useSyncExternalStore(subscribe, darkTheme, () => false);
  const Icon = dark ? Sun : Moon;
  return (
    <Button className="icon-button theme-toggle" aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
      onClick={() => {
        const theme = darkTheme() ? "light" : "dark";
        document.documentElement.dataset.theme = theme;
        try { localStorage.setItem("qg-theme", theme); } catch {}
        window.dispatchEvent(new Event(themeChange));
      }}>
      <Icon aria-hidden="true" size={18} />
    </Button>
  );
}
