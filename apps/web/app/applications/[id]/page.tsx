import { notFound } from "next/navigation";
import { ApplicationDetails } from "../../../components/workspace/application-detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";

export const metadata = { title: "Application details" };

export default async function ApplicationPage({ params }: PageProps<"/applications/[id]">) {
  const { id } = await params;
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) notFound();
  return <WorkspaceBoundary route="/applications" section="Applications"><ApplicationDetails id={id} /></WorkspaceBoundary>;
}
