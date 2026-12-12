import { PatchPRApp } from "@/components/patchpr-app";

// Static shell: the session is read by /api/me from the client, never during prerendering.
export default function Home() {
  return <PatchPRApp />;
}
