import { listen, type UnlistenFn } from "../lib/events";
import { api } from "./api";
import type {
  AiDonePayload,
  AiStreamEvent,
  AskQuestion,
  ChatRequest,
  TodoItem,
  Usage,
} from "./types";
import { errorMessage } from "./commandError";
import { newId } from "./ids";

/**
 * How long a run the backend reports as ended gets for its terminal event to
 * arrive. The backend sends that event before it drops the registration, but
 * the probe's answer travels on another connection and can overtake it.
 */
const LATE_TERMINAL_GRACE_MS = 500;

export interface StreamHandlers {
  onStarted?: (runId: string) => void;
  onDelta?: (content: string) => void;
  onReasoning?: (content: string) => void;
  onUsage?: (usage: Usage) => void;
  onContextBudget?: (budget: {
    estimatedTokens: number;
    contextWindow: number;
    reservedOutputTokens: number;
  }) => void;
  onContextCompacted?: (compaction: {
    summarizedMessages: number;
    summary: string;
  }) => void;
  onToolStart?: (tc: { toolCallId: string; name: string; arguments: string }) => void;
  onToolResult?: (tr: {
    toolCallId: string;
    name: string;
    success: boolean;
    durationMs: number;
    resultPreview: string;
  }) => void;
  onPermissionRequest?: (p: { requestId: string; tool: string; arguments: string }) => void;
  onAskUser?: (a: { requestId: string; questions: AskQuestion[] }) => void;
  /** A queued mid-run message was folded into the conversation. */
  onSteer?: (text: string) => void;
  /** The agent's todo list changed; carries the whole list. */
  onTodos?: (items: TodoItem[]) => void;
  onDone?: (payload: AiDonePayload) => void;
  onError?: (message: string) => void;
}

export interface StreamHandle {
  /** Client-owned identity, available before listener setup or command invoke. */
  runId: string;
  /** Settles after a matching terminal event, invoke failure, or disposal. */
  finished: Promise<void>;
  /** Waits for backend registration before sending cancellation. */
  cancel: () => Promise<void>;
  /** Requests native cancellation, stops delivery, and tears down listeners. */
  dispose: () => void;
}

/**
 * Start a streaming agent turn: subscribes to the `ai://*` event bus, invokes
 * the `stream_chat` command, and routes events to the handlers. The returned
 * handle exposes the client-owned run id immediately. All listeners are torn
 * down when this run settles (matching done/error, invoke rejection, disposal).
 */
export function streamChat(req: ChatRequest, h: StreamHandlers): StreamHandle {
  const runId = newId();
  const unlisteners: UnlistenFn[] = [];
  let disposed = false;
  let settled = false;
  let cancellationRequested = false;
  let cancellation: Promise<void> | null = null;
  let resolveTerminal!: () => void;
  let resolveSetup!: (ready: boolean) => void;
  const terminal = new Promise<void>((resolve) => {
    resolveTerminal = resolve;
  });
  const setup = new Promise<boolean>((resolve) => {
    resolveSetup = resolve;
  });

  const requestCancellation = (): Promise<void> => {
    cancellationRequested = true;
    cancellation ??= setup.then(async (ready) => {
      if (ready) await api.cancelChat(runId);
    });
    return cancellation;
  };

  const cleanup = () => {
    while (unlisteners.length > 0) {
      try {
        unlisteners.pop()?.();
      } catch {
        /* Listener cleanup is best-effort and idempotent. */
      }
    }
  };

  const settle = (callback?: () => void) => {
    if (disposed || settled) return;
    settled = true;
    try {
      callback?.();
    } finally {
      cleanup();
      resolveTerminal();
    }
  };

  const reportError = (error: unknown) => {
    settle(() => h.onError?.(errorMessage(error)));
  };

  let launched = false;
  let reconciliation: Promise<void> | null = null;
  let signalsWhileProbing = false;
  /** A signal that landed before the run existed, when there was nothing to ask. */
  let signalBeforeLaunch = false;

  // The transport does not replay frames sent while it was down, so a
  // reconnect or a lag drop can have swallowed the terminal event. The
  // backend's registry is then the one remaining source: a run it no longer
  // holds ended without its notice being seen, and the stream settles here.
  const reconcileWithBackend = (): Promise<void> => {
    if (disposed || settled) return Promise.resolve();
    if (!launched) {
      signalBeforeLaunch = true;
      return Promise.resolve();
    }
    // A signal that lands while a probe is in flight asks again afterwards:
    // the answer on its way was decided before this frame loss happened.
    if (reconciliation) {
      signalsWhileProbing = true;
      return reconciliation;
    }
    reconciliation = (async () => {
      try {
        if (await api.chatRunActive(runId)) return;
        await new Promise<void>((resolve) => setTimeout(resolve, LATE_TERMINAL_GRACE_MS));
        settle(() =>
          h.onError?.(
            "the connection was lost before the run finished; the text shown is what arrived",
          ),
        );
      } catch {
        // A probe that could not be sent says nothing about the run: its
        // events may still arrive, so the stream is left alone.
      } finally {
        reconciliation = null;
        if (signalsWhileProbing) {
          signalsWhileProbing = false;
          void reconcileWithBackend();
        }
      }
    })();
    return reconciliation;
  };

  const dispatch = (callback: () => void) => {
    if (disposed || settled) return;
    try {
      callback();
    } catch (error) {
      reportError(error);
    }
  };

  const register = async <T>(
    event: string,
    callback: (payload: T) => void,
  ): Promise<boolean> => {
    const unlisten = await listen<T>(event, ({ payload }) => callback(payload));
    if (disposed || settled) {
      unlisten();
      return false;
    }
    unlisteners.push(unlisten);
    return true;
  };

  const launch = (async () => {
    let ready = false;
    try {
      if (
        !(await register<{ runId: string }>("ai://started", (payload) => {
          if (payload.runId === runId) dispatch(() => h.onStarted?.(runId));
        }))
      ) {
        return;
      }
      if (
        !(await register<AiStreamEvent>("ai://event", (ev) => {
          if (ev.runId !== runId) return;
          dispatch(() => {
            switch (ev.type) {
              case "delta":
                h.onDelta?.(ev.content);
                break;
              case "reasoning":
                h.onReasoning?.(ev.content);
                break;
              case "usage":
                h.onUsage?.(ev.usage);
                break;
              case "context_budget":
                h.onContextBudget?.({
                  estimatedTokens: ev.estimatedTokens,
                  contextWindow: ev.contextWindow,
                  reservedOutputTokens: ev.reservedOutputTokens,
                });
                break;
              case "context_compacted":
                h.onContextCompacted?.({
                  summarizedMessages: ev.summarizedMessages,
                  summary: ev.summary,
                });
                break;
              case "tool_start":
                h.onToolStart?.({
                  toolCallId: ev.toolCallId,
                  name: ev.name,
                  arguments: ev.arguments,
                });
                break;
              case "tool_result":
                h.onToolResult?.({
                  toolCallId: ev.toolCallId,
                  name: ev.name,
                  success: ev.success,
                  durationMs: ev.durationMs,
                  resultPreview: ev.resultPreview,
                });
                break;
              case "steer":
                h.onSteer?.(ev.text);
                break;
              case "todos":
                h.onTodos?.(ev.items);
                break;
              case "permission_request":
                h.onPermissionRequest?.({
                  requestId: ev.requestId,
                  tool: ev.tool,
                  arguments: ev.arguments,
                });
                break;
              case "ask_user":
                h.onAskUser?.({
                  requestId: ev.requestId,
                  questions: ev.questions,
                });
                break;
            }
          });
        }))
      ) {
        return;
      }
      if (
        !(await register<AiDonePayload>("ai://done", (payload) => {
          if (payload.runId === runId) settle(() => h.onDone?.(payload));
        }))
      ) {
        return;
      }
      if (
        !(await register<{ runId: string; message: string }>(
          "ai://error",
          (payload) => {
            if (payload.runId === runId) {
              settle(() => h.onError?.(payload.message));
            }
          },
        ))
      ) {
        return;
      }

      for (const event of ["transport://reconnected", "transport://lagged"]) {
        if (!(await register<unknown>(event, () => void reconcileWithBackend()))) {
          return;
        }
      }

      const started = await api.streamChat(req, runId);
      if (started.runId !== runId) {
        throw new Error("AI stream started with an unexpected run id");
      }
      ready = true;
      launched = true;
      // A frame the transport dropped while the run was starting can have
      // been its last one, so the signal is asked about once there is a run.
      if (signalBeforeLaunch) {
        signalBeforeLaunch = false;
        void reconcileWithBackend();
      }
    } catch (error) {
      if (!disposed) reportError(error);
    } finally {
      resolveSetup(ready);
      if (ready && cancellationRequested) {
        try {
          await requestCancellation();
        } catch {
          /* Disposal still completes when native cancellation cannot be acknowledged. */
        }
      }
    }
  })();

  const dispose = () => {
    if (disposed || settled) return;
    disposed = true;
    settled = true;
    cleanup();
    void requestCancellation()
      .catch(() => undefined)
      .finally(resolveTerminal);
  };

  return {
    runId,
    finished: Promise.all([launch, terminal]).then(() => undefined),
    cancel: async () => {
      if (settled && !disposed) return;
      await requestCancellation();
    },
    dispose,
  };
}
