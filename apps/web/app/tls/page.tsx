import { TLSAnalyzer } from "../../components/tls/analyzer";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "TLS analyzer" };

function jobId(value: string | string[] | undefined) {
  return typeof value === "string" && scanIdPattern.test(value) ? value : "";
}

export default async function TLSPage({ searchParams }: PageProps<"/tls">) {
  const { classical, hybrid } = await searchParams;
  return <WorkspaceBoundary route="/tls" section="TLS analyzer" workspaceLanding="/tls">
    <TLSAnalyzer initialSelection={{ "tls13-x25519-v1": jobId(classical), "tls13-x25519mlkem768-v1": jobId(hybrid) }} />
  </WorkspaceBoundary>;
}
