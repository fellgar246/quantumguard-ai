import type { Metadata } from "next";
import type { ReactNode } from "react";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "./globals.css";

export const metadata: Metadata = {
  title: "Security overview | QuantumGuard",
  description: "A local fixture workspace for reviewing post-quantum readiness and evidence.",
};

const themeInitializer = "try { if (localStorage.getItem('qg-theme') === 'dark') document.documentElement.dataset.theme = 'dark'; } catch {}";

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <head><script dangerouslySetInnerHTML={{ __html: themeInitializer }} /></head>
      <body>{children}</body>
    </html>
  );
}
