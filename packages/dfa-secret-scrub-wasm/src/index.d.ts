export type BuiltinRuleName =
  | "GithubCrc32Token"
  | "NpmCrc32Token"
  | "AwsAccessKeyId"
  | "StripeApiKey"
  | "SlackApiToken"
  | "PypiMacaroonToken"
  | "JwtThreeSegment"
  | "PaymentCardLuhn"
  | "ContextualField";

export type RuleName = BuiltinRuleName | (string & {});

export type BoundaryMode =
  | "identifier"
  | "base64url"
  | "whitespace_or_punct"
  | "none";

export interface CustomRuleSpec {
  readonly name: string;
  readonly prefixes: readonly string[];
  readonly pattern: string;
  readonly maxLen: number;
  readonly boundary?: BoundaryMode;
}

export interface ContextConfig {
  readonly keys?: readonly string[];
  readonly minValueLen?: number;
  readonly redactJson?: boolean;
  readonly redactKv?: boolean;
  readonly redactHeaders?: boolean;
  readonly redactQuery?: boolean;
}

export interface CompileRulesetOptions {
  readonly includeDefaults?: boolean;
  readonly customRules?: readonly CustomRuleSpec[];
  readonly contextual?: boolean | ContextConfig;
}

export interface CompiledRulesetHandle {
  readonly disposed: boolean;
  dispose(): void;
  [Symbol.dispose](): void;
}

export type RedactionOptions =
  | {
      readonly mode: "static";
      readonly replacement?: string;
    }
  | {
      readonly mode: "rule";
    }
  | {
      readonly mode: "hmac-sha256";
      readonly key: Uint8Array;
      readonly prefix?: string;
      readonly hexChars?: number;
    };

export interface StreamMetrics {
  readonly bytesScanned: bigint;
  readonly findingsCount: bigint;
  readonly bytesRedacted: bigint;
  readonly prefilterHits: bigint;
  readonly dfaTransitions: bigint;
  readonly peakHoldbackBytes: bigint;
}

export interface ScrubFinding {
  readonly rule: RuleName;
  readonly startOffset: bigint;
  readonly endOffset: bigint;
  readonly checksumVerified: boolean;
}

export interface ScrubStreamOptions {
  readonly replacement?: string;
  readonly ruleset?: CompiledRulesetHandle;
  readonly includeDefaults?: boolean;
  readonly customRules?: readonly CustomRuleSpec[];
  readonly contextual?: boolean | ContextConfig;
  readonly redaction?: RedactionOptions;
  readonly onFinding?: (finding: ScrubFinding) => void;
  readonly onMetrics?: (metrics: StreamMetrics) => void;
}

export function compileRuleset(
  options?: CompileRulesetOptions,
): CompiledRulesetHandle;

export function createSecretScrubTransformStream(
  options?: ScrubStreamOptions,
): TransformStream<Uint8Array, Uint8Array>;

export function scrubBytes(
  input: Uint8Array,
  options?: ScrubStreamOptions,
): {
  readonly output: Uint8Array;
  readonly findings: readonly ScrubFinding[];
  readonly metrics: StreamMetrics;
};
