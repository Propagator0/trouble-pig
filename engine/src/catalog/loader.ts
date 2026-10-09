/**
 * engine/src/catalog/loader.ts
 * Loads catalog/findings.json and provides headline lookup.
 * The catalog is bundled at build time; no runtime fetch.
 */

// This import resolves at build time via the bundler.
// In the Web Worker, it becomes a static import of the JSON.
import CATALOG from "../../../catalog/findings.json" assert { type: "json" };

interface CatalogEntry {
  finding_type: string;
  headline: string;
  description: string;
  severity: string;
  confidence: string;
  analyzer: string;
  recommendation: string;
  doc_anchor: string;
}

const headlineMap = new Map<string, string>();
const catalogMap = new Map<string, CatalogEntry>();

for (const entry of (CATALOG as { findings: CatalogEntry[] }).findings) {
  headlineMap.set(entry.finding_type, entry.headline);
  catalogMap.set(entry.finding_type, entry);
}

export function getHeadline(finding_type: string, fallback?: string): string {
  return headlineMap.get(finding_type) ?? fallback ?? finding_type;
}

export function getCatalogEntry(finding_type: string): CatalogEntry | undefined {
  return catalogMap.get(finding_type);
}
