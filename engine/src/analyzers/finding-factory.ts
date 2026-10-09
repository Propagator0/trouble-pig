/**
 * engine/src/analyzers/finding-factory.ts
 * Creates Finding objects with headlines from the catalog.
 * Every finding in the engine goes through makeFinding().
 */

import type { Finding, Severity, Confidence, DetectionLevel } from "../types.js";
import { getHeadline } from "../catalog/loader.js";

let _idCounter = 0;
function nextId(): string {
  return (Date.now().toString(16) + (_idCounter++).toString(16).padStart(4, "0")).slice(-12);
}

interface FindingInit {
  description: string;
  severity: Severity;
  confidence: Confidence;
  detection: DetectionLevel;
  offset?: number | null;
  length?: number | null;
  resource_index?: number | null;
  evidence?: string[];
  extracted?: string | null;
  recommendation?: string | null;
  tags?: string[];
}

export function makeFinding(
  analyzer: string,
  finding_type: string,
  init: FindingInit
): Finding {
  return {
    id: nextId(),
    analyzer,
    finding_type,
    headline: getHeadline(finding_type, init.description.slice(0, 80)),
    description: init.description,
    severity: init.severity,
    confidence: init.confidence,
    detection: init.detection,
    offset: init.offset ?? null,
    length: init.length ?? null,
    resource_index: init.resource_index ?? null,
    evidence: init.evidence ?? [],
    extracted: init.extracted ?? null,
    recommendation: init.recommendation ?? null,
    tags: init.tags ?? [],
  };
}
