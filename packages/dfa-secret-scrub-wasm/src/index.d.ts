export type RuleName =
  | "GithubCrc32Token"
  | "NpmCrc32Token"
  | "AwsAccessKeyId"
  | "StripeApiKey"
  | "SlackApiToken"
  | "PypiMacaroonToken"
  | "JwtThreeSegment"
  | "PaymentCardLuhn";

export interface ScrubFinding {
  readonly rule: RuleName;
  readonly startOffset: bigint;
  readonly endOffset: bigint;
  readonly checksumVerified: boolean;
}

export interface ScrubStreamOptions {
  readonly replacement?: string;
  readonly onFinding?: (finding: ScrubFinding) => void;
}

export function createSecretScrubTransformStream(
  options?: ScrubStreamOptions,
): TransformStream<Uint8Array, Uint8Array>;

export function scrubBytes(
  input: Uint8Array,
  options?: ScrubStreamOptions,
): {
  readonly output: Uint8Array;
  readonly findings: readonly ScrubFinding[];
};
