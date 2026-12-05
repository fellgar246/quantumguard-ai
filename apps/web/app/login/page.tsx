import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { LoginForm } from "../../components/workspace/login";
import { ThemeToggle } from "../../components/layout/theme-toggle";

export const metadata = { title: "Sign in" };

export default function LoginPage() {
  return <main className="login-screen">
    <header><span><ShieldCheck size={23} aria-hidden="true" />QuantumGuard</span><ThemeToggle /></header>
    <LoginForm />
    <Link href="/overview" prefetch={false}>Explore the demo</Link>
  </main>;
}
