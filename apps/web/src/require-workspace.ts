import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { apiOrigin, sessionCookies } from "./api-origin";

export async function validateWorkspacePage(): Promise<boolean> {
  const jar = await cookies();
  const credentials = sessionCookies.flatMap((name) => {
    const value = jar.get(name)?.value;
    return value && /^[A-Za-z0-9_-]{43}$/.test(value) ? [`${name}=${value}`] : [];
  });
  if (!credentials.length) redirect("/login");
  let status;
  try {
    const response = await fetch(new URL("/api/v1/auth/me", apiOrigin()), {
      headers: { Cookie: credentials.join("; ") }, cache: "no-store", redirect: "error",
      signal: AbortSignal.timeout(5_000),
    });
    status = response.status;
    await response.body?.cancel();
  } catch {
    return false;
  }
  if (status === 401) redirect("/login");
  return status === 200;
}
