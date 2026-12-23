const REPO = "CuriouserLabs/maillet-rs";
export const REPO_URL = `https://github.com/${REPO}`;

export type Download = { arch: "x86_64" | "aarch64"; url: string; checksum: string; size: number };
export type Measurement = { arch: string; binary_mib: number; idle_mib: number; after_load_mib: number };
export type Project = { sourcePublic: boolean; version?: string; downloads: Download[]; measured: Measurement[] };

type Asset = { name: string; browser_download_url: string; size: number };

// Anonymous on purpose: the page only ever offers what any visitor can fetch.
const get = (url: string) =>
  fetch(url, { headers: { accept: "application/vnd.github+json" }, next: { revalidate: 600 } });

export async function loadProject(): Promise<Project> {
  const none: Project = { sourcePublic: false, downloads: [], measured: [] };
  try {
    const repo = await get(`https://api.github.com/repos/${REPO}`);
    if (!repo.ok) return none;
    const response = await get(`https://api.github.com/repos/${REPO}/releases/latest`);
    if (!response.ok) return { ...none, sourcePublic: true };
    const release: { tag_name: string; assets: Asset[] } = await response.json();
    const find = (name: string) => release.assets.find((a) => a.name === name);

    const downloads: Download[] = [];
    const measured: Measurement[] = [];
    for (const arch of ["x86_64", "aarch64"] as const) {
      const file = find(`maillet-linux-${arch}.tar.gz`);
      const sum = find(`maillet-linux-${arch}.tar.gz.sha256`);
      if (file && sum) {
        downloads.push({ arch, url: file.browser_download_url, checksum: sum.browser_download_url, size: file.size });
      }
      const report = find(`measure-${arch}.json`);
      if (report) {
        const r = await get(report.browser_download_url);
        if (r.ok) measured.push({ arch, ...(await r.json()) });
      }
    }
    return { sourcePublic: true, version: release.tag_name, downloads, measured };
  } catch {
    return none;
  }
}
