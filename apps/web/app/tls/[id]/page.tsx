import { notFound } from "next/navigation";
import { TLSDetail } from "../../../components/tls/evidence";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { scanIdPattern } from "../../../src/scans";

export const metadata = { title: "TLS scan details" };

export default async function TLSDetailPage({ params }: PageProps<"/tls/[id]">) {
  const { id } = await params;
  if (!scanIdPattern.test(id)) notFound();
  return <WorkspaceBoundary route="/tls" section="TLS analyzer" workspaceLanding="/tls">
    <TLSDetail key={id} id={id} />
  </WorkspaceBoundary>;
}
