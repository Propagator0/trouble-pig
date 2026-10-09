/**
 * engine/src/worker/worker.ts
 *
 * Web Worker entry point. Receives analyse requests from the UI thread,
 * runs the pipeline, posts the result back.
 *
 * Message protocol (both directions use structured clone):
 *
 *   UI → Worker:
 *     { type: "ANALYSE", id: string, filename: string, data: ArrayBuffer }
 *
 *   Worker → UI:
 *     { type: "RESULT",  id: string, json: string }         // success
 *     { type: "ERROR",   id: string, message: string }      // failure
 *     { type: "PROGRESS", id: string, stage: string }       // optional
 */

import { analyzeToJson } from "../index.js";

type InMessage =
  | { type: "ANALYSE"; id: string; filename: string; data: ArrayBuffer }

type OutMessage =
  | { type: "RESULT";   id: string; json: string }
  | { type: "ERROR";    id: string; message: string }
  | { type: "PROGRESS"; id: string; stage: string }

function post(msg: OutMessage) {
  self.postMessage(msg);
}

self.onmessage = async (event: MessageEvent<InMessage>) => {
  const msg = event.data;

  if (msg.type !== "ANALYSE") return;

  const { id, filename, data } = msg;

  try {
    post({ type: "PROGRESS", id, stage: "identification" });
    const json = await analyzeToJson(filename, new Uint8Array(data));
    post({ type: "RESULT", id, json });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    post({ type: "ERROR", id, message });
  }
};
