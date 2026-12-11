#!/usr/bin/env node
/**
 * `uncentral-tui`: interactive terminal UI for Uncentral built on `tui-sdk.dev`.
 *
 * Connects directly to the UID-authenticated `uncentral-daemon.sock` (works with both
 * headless `uncentral-ctl daemon` and the unified desktop tray app), and exposes an
 * optional `tui/agent` server (`uncentral-tui mcp`) for AI-agent terminal control.
 */

import { runApp } from "tui";
import { agentServer } from "tui/agent";
import { createUncentralTui, type DaemonTransport, UNCENTRAL_THEME } from "./app.ts";
import {
  type DaemonRequest,
  type DaemonResponse,
  type DaemonSnapshot,
  readTailLogLines,
  resolveDaemonPaths,
  sendDaemonRequest,
} from "./ipc.ts";

function createDemoTransport(): { transport: DaemonTransport; initialSnapshot: DaemonSnapshot } {
  let state: DaemonSnapshot = {
    pid: process.pid,
    uptimeSecs: 14_820,
    state: "seeding",
    headline: "Uncentral · Sharing 2 models · 42.6 GB this month",
    adaptiveReason: "AC power · balanced mode · zero-copy cache",
    identityFingerprint: "9f4c2a1b8e03",
    pointsTotal: 1_840,
    streakDays: 14,
    badgesCount: 4,
    signedProofsCount: 96,
    sharedBytesMonth: 42_600_000_000,
    totalBytesUploaded: 184_200_000_000,
    currentUploadBps: 18_400_000,
    maxUploadBps: 40_000_000,
    totalConnectedPeers: 9,
    seederRunning: true,
    mirrorEndpoint: "http://127.0.0.1:7869",
    sharingEnabled: true,
    strength: "Balanced",
    stealthMode: false,
    socks5Proxy: null,
    panicActive: false,
    scanning: false,
    models: [
      {
        id: "hf:Qwen/Qwen3-0.6B-FP8@e5be08033360",
        name: "Qwen/Qwen3-0.6B-FP8",
        repoId: "Qwen/Qwen3-0.6B-FP8",
        revision: "e5be08033360",
        ecosystem: "Hugging Face",
        sizeBytes: 1_078_885_538,
        license: "Apache-2.0",
        autoSeedEligible: true,
        verified: true,
        corrupted: false,
        seedingEnabled: true,
        uploadedBytes: 14_200_000_000,
        uploadBps: 6_200_000,
        connectedPeers: 4,
        estimatedSeeders: 2,
        infohashV2: "395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731",
        magnetUri:
          "magnet:?xt=urn:btmh:1220395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731",
      },
      {
        id: "hf:deepseek-ai/DeepSeek-R1-Distill-Qwen-14B@main",
        name: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
        repoId: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
        revision: "main",
        ecosystem: "Hugging Face",
        sizeBytes: 29_500_000_000,
        license: "MIT",
        autoSeedEligible: true,
        verified: true,
        corrupted: false,
        seedingEnabled: true,
        uploadedBytes: 28_400_000_000,
        uploadBps: 12_200_000,
        connectedPeers: 5,
        estimatedSeeders: 1,
        magnetUri: "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      },
    ],
    activeDownloads: [],
    endangeredOpenFace: [
      {
        repoId: "allenai/Molmo3-8B",
        repoType: "model",
        revision: "main",
        sizeBytes: 34_800_000_000,
        license: "apache-2.0",
        seederCount: 0,
        health: "endangered",
        verifiedWitnesses: 1,
        infohashV2: "a".repeat(64),
        magnetUri: `magnet:?xt=urn:btmh:1220${"a".repeat(64)}`,
        summary: "Endangered Tier-0 multimodal open model.",
      },
      {
        repoId: "open-thoughts/OpenThoughts3-1.2M",
        repoType: "dataset",
        revision: "main",
        sizeBytes: 28_200_000_000,
        license: "apache-2.0",
        seederCount: 1,
        health: "endangered",
        verifiedWitnesses: 1,
        infohashV2: "b".repeat(64),
        magnetUri: `magnet:?xt=urn:btmh:1220${"b".repeat(64)}`,
        summary: "Endangered pure-data reasoning corpus.",
      },
    ],
  };

  const transport: DaemonTransport = {
    async send(req: DaemonRequest): Promise<DaemonResponse> {
      const ack = (message: string): DaemonResponse => ({
        status: "ack",
        message,
        snapshot: state,
      });
      switch (req.cmd) {
        case "get_snapshot":
          return { status: "snapshot", snapshot: state };
        case "set_sharing":
          state = { ...state, sharingEnabled: req.enabled, panicActive: false };
          return ack(req.enabled ? "Sharing enabled (demo)" : "Sharing paused (demo)");
        case "set_strength":
          state = { ...state, strength: req.strength };
          return ack(`Strength set to ${req.strength} (demo)`);
        case "set_stealth":
          state = { ...state, stealthMode: req.enabled };
          return ack(req.enabled ? "Stealth mode enabled (demo)" : "Stealth mode disabled (demo)");
        case "set_model_seeding":
          state = {
            ...state,
            models: state.models.map((m) =>
              m.id === req.model_query ? { ...m, seedingEnabled: req.enabled } : m,
            ),
          };
          return ack(`Updated ${req.model_query} (demo)`);
        case "start_download":
          state = {
            ...state,
            activeDownloads: [
              ...state.activeDownloads,
              {
                id: `dl-demo-${Date.now()}`,
                repoId: req.repo_id,
                isDataset: req.is_dataset,
                status: "downloading",
                source: req.magnet ? "p2p-magnet" : "bep19+p2p",
                message: "Fetching verified pieces (demo)",
              },
            ],
          };
          return ack(`Queued ${req.repo_id} (demo)`);
        case "rescan_now":
          return ack("Rescan triggered (demo)");
        case "panic_stop":
          state = {
            ...state,
            panicActive: true,
            sharingEnabled: false,
            seederRunning: false,
            currentUploadBps: 0,
            totalConnectedPeers: 0,
            endangeredOpenFace: [],
          };
          return ack("Panic stop complete (demo)");
        default:
          return ack("OK");
      }
    },
  };

  return { transport, initialSnapshot: state };
}

const TUI_VERSION = "0.1.6";

async function main() {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    process.stdout.write(
      `uncentral-tui ${TUI_VERSION} — interactive physics terminal UI for Uncentral\n` +
        "Usage: uncentral-tui [--demo] [--version] [--help]\n" +
        "  --demo     Run against an in-memory simulated daemon\n" +
        "  --version  Print version and exit\n" +
        "  --help     Show this help message\n",
    );
    return;
  }
  if (process.argv.includes("--version") || process.argv.includes("-v")) {
    process.stdout.write(`uncentral-tui ${TUI_VERSION}\n`);
    return;
  }
  const isDemo = process.argv.includes("--demo");
  const paths = resolveDaemonPaths();
  let appRef: ReturnType<typeof runApp> | null = null;

  let transport: DaemonTransport;
  let initialSnapshot: DaemonSnapshot | null = null;

  if (isDemo) {
    const demo = createDemoTransport();
    transport = demo.transport;
    initialSnapshot = demo.initialSnapshot;
  } else {
    transport = {
      send: (req) => sendDaemonRequest(req, paths, 3000),
    };
    try {
      const resp = await transport.send({ cmd: "get_snapshot" });
      if (resp.status === "snapshot") {
        initialSnapshot = resp.snapshot;
      }
    } catch {
      initialSnapshot = null;
    }
  }

  const controller = createUncentralTui({
    transport,
    initialSnapshot,
    initialLogs: isDemo
      ? ["[demo] uncentral-tui connected to simulated daemon", "[demo] 2 verified models hosting"]
      : readTailLogLines(paths.logPath, 200),
    onRedraw: (): void => {
      if (appRef) appRef.redraw();
    },
    onQuit: (): void => {
      if (appRef) appRef.stop();
    },
  });

  const app = runApp({
    view: controller.view,
    keys: controller.keys,
    theme: UNCENTRAL_THEME,
    fps: 30,
    mouse: true,
    // Gate Panic confirmation dialogs so external AI agents cannot trigger Panic stop autonomously.
    agent: agentServer({
      name: "uncentral",
      allow: (step) => step.component !== "dialog",
    }),
  });
  appRef = app;

  let demoTick = 0;
  const pollTimer = setInterval(() => {
    if (isDemo) {
      demoTick += 1;
      void transport.send({ cmd: "get_snapshot" }).then((resp) => {
        if (resp.status === "snapshot") {
          const base = resp.snapshot;
          const active = base.sharingEnabled && !base.panicActive;
          const bps = active
            ? Math.round(
                16_500_000 +
                  4_800_000 * Math.sin(demoTick * 0.55) +
                  2_200_000 * Math.cos(demoTick * 1.15),
              )
            : 0;
          controller.setSnapshot(
            {
              ...base,
              uptimeSecs: base.uptimeSecs + demoTick,
              currentUploadBps: bps,
              sharedBytesMonth: base.sharedBytesMonth + Math.round(bps * 0.75),
            },
            undefined,
          );
        }
      });
    } else {
      void transport
        .send({ cmd: "get_snapshot" })
        .then((resp) => {
          if (resp.status === "snapshot") {
            controller.setSnapshot(resp.snapshot, undefined);
          }
        })
        .catch(() => {
          controller.setSnapshot(
            null,
            "Daemon offline · run `uncentral-ctl daemon start` or launch Uncentral tray app",
          );
        });
      controller.setLogs(readTailLogLines(paths.logPath, 200));
    }
  }, isDemo ? 650 : 1500);

  try {
    await app.done();
  } finally {
    clearInterval(pollTimer);
  }
}

void main();
