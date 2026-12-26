import { describe, expect, it } from "vitest";
import { DEFAULT_SETTINGS, type Settings } from "../src/config/settings.js";
import { getModelPreset } from "../src/config/model-catalog.js";
import {
  resolveEffectiveCompactionThreshold,
  resolveEffectiveMaxTokens,
} from "../src/core/model-adapter.js";

const wideWindow: Settings = {
  ...DEFAULT_SETTINGS,
  provider: "openai-compatible",
  model: "gpt-4.1-mini",
  max_tokens: 4_096,
  compaction_threshold_tokens: 180_000,
};

const smallWindow: Settings = {
  ...DEFAULT_SETTINGS,
  provider: "deepseek",
  model: "deepseek-chat",
  reasoning_effort: "none",
  max_tokens: 4_096,
  compaction_threshold_tokens: 180_000,
};

describe("model-aware compaction threshold", () => {
  it("keeps the configured threshold when the model window is large enough", () => {
    expect(getModelPreset("openai-compatible", "gpt-4.1-mini")?.contextWindow).toBe(
      1_000_000,
    );
    expect(resolveEffectiveCompactionThreshold(wideWindow, 2_000)).toBe(180_000);
  });

  it("caps a fixed 180k threshold by the window of a 128k model", () => {
    expect(getModelPreset("deepseek", "deepseek-chat")?.contextWindow).toBe(128_000);
    // 128_000 - 4_096 (output reservation) - 2_000 (tool definitions) = 121_904
    // 121_904 * 0.8 = 97_523.2 -> 97_523
    expect(resolveEffectiveCompactionThreshold(smallWindow, 2_000)).toBe(97_523);
  });

  it("never raises a threshold the user configured lower", () => {
    expect(
      resolveEffectiveCompactionThreshold(
        { ...smallWindow, compaction_threshold_tokens: 4_000 },
        2_000,
      ),
    ).toBe(4_000);
  });

  it("leaves the configured value untouched for models without a catalog window", () => {
    expect(getModelPreset("openai-compatible", "my-custom-model")?.contextWindow).toBeUndefined();
    expect(
      resolveEffectiveCompactionThreshold(
        { ...wideWindow, model: "my-custom-model" },
        2_000,
      ),
    ).toBe(180_000);
  });

  it("falls back to a safe default when the configured value is unusable", () => {
    expect(
      resolveEffectiveCompactionThreshold(
        { ...wideWindow, compaction_threshold_tokens: 0 },
        2_000,
      ),
    ).toBe(180_000);
  });

  it("clamps to the schema minimum when reservations exceed the window", () => {
    expect(resolveEffectiveCompactionThreshold(smallWindow, 200_000)).toBe(4_000);
  });

  it("stays below the usable window even for reasoning models", () => {
    const reasoner: Settings = {
      ...smallWindow,
      model: "deepseek-reasoner",
    };
    const reserved = resolveEffectiveMaxTokens(reasoner) + 2_000;
    const threshold = resolveEffectiveCompactionThreshold(reasoner, 2_000);
    expect(threshold).toBeLessThanOrEqual(Math.floor((128_000 - reserved) * 0.8));
    expect(threshold).toBeGreaterThanOrEqual(4_000);
  });
});
