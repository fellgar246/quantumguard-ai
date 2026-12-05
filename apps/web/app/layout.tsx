import type { Metadata } from "next";
import type { ReactNode } from "react";
import { headers } from "next/headers";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "QuantumGuard", template: "%s | QuantumGuard" },
  description: "A local fixture workspace for reviewing post-quantum readiness and evidence.",
};

const themeInitializer = "try { if (localStorage.getItem('qg-theme') === 'dark') document.documentElement.dataset.theme = 'dark'; } catch {}";

export default async function RootLayout({ children }: { children: ReactNode }) {
  const nonce = (await headers()).get("x-qg-nonce") ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <head><script nonce={nonce} dangerouslySetInnerHTML={{ __html: themeInitializer }} /></head>
      <body>{children}</body>
    </html>
  );
}
