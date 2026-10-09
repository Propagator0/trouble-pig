import type { ArtifactMeta, ChannelSpec, Bundle } from "@mfy/schema";

// Create a minimal FileNode for the files array
const mockFileNode = {
  n: "mock.txt",
  l: "mock.txt",
  id: "file-1",
};

// Define the shape of a mock report object that has a file property
interface MockReport {
  file: string;
  // other properties as needed for the web app
}

// Mock REGISTRY that satisfies the schema
export const REGISTRY: ArtifactMeta[] = [
  {
    id: "artifact-1",
    reg: "test/favicon.ico",
    name: "Test Favicon",
    sub: "test",
    cat: "test",
    proj: "test",
    zone: "test",
    preview: "ico",
    vector: "passive",
    persist: "none",
    cap: "test",
    mech: "test",
    files: [mockFileNode],
    status: "stub",
  }
];

// Define the shape of GenResult based on usage in the web app
export interface GenResult {
  meta: ArtifactMeta;
  bundle: Bundle;
  spec: ChannelSpec;
}

// Mock generate function
export function generate(selection: string): GenResult {
  const meta = REGISTRY[0];
  
  const bundle: Bundle = {
    reg: meta.reg,
    name: meta.name + " (generated)",
    runAs: "static",
    files: [
      {
        path: "/generated/file1.txt",
        size: 1024,
        lang: "txt",
      }
    ],
    shell: [],
    at: new Date().toISOString(),
  };
  
  const spec: ChannelSpec = {
    reg: meta.reg,
    write: "test",
    persist: [],
    vary: [],
    observe: [],
    capacity: "test",
  };
  
  return { meta, bundle, spec };
}

// Mock analyze function - returns a mock report object synchronously
export function analyze(buf: Uint8Array, filename: string): MockReport {
  // In a real implementation, this would process the buffer and filename
  // For now, return a mock object with a file property derived from filename
  return {
    file: filename,
  };
}

// Mock suggestArtifact function - takes a report and returns a suggested artifact reg string
export function suggestArtifact(report: MockReport): string {
  // In reality, this would analyze the report and suggest an artifact
  // For now, return the reg of the first registry item
  return REGISTRY[0].reg;
}
