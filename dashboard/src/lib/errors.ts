import { errorText } from "./chain";

/** Plain-language explanations for the contracts' custom errors. */
const MESSAGES: Record<string, string> = {
  NotAuthorized: "You are not the owner of this name, so this change is not allowed.",
  NotControllable: "This name has expired or no longer exists, so it cannot be changed.",
  NameUnavailable: "This name is already taken.",
  NoCommitment: "No reservation was found for this name from your wallet. Reserve it first.",
  RevealTooEarly: "Almost there. Wait a few more seconds and try again.",
  CommitmentExpired: "Your reservation expired (it lasts 24 hours). Reserve the name again.",
  CommitmentExists: "You already reserved this name. Continue with the next step.",
  RateLimited: "This wallet registered 5 names in the last hour, which is the limit. Try again later.",
  IsPaused: "New registrations are paused right now. Renewals and record changes still work.",
  InsufficientPayment: "The payment is lower than the current price. Check the price and try again.",
  LabelTooShort: "Names must be at least 3 characters long.",
  InvalidLabel: "This name contains characters that are not allowed. Use a-z, 0-9 and hyphens.",
  InvalidName: "This name is too long.",
  InvalidDuration: "That period is not allowed. Names can be paid for up to 5 years ahead.",
  InvalidRRset: "These records are not valid, or are too large (512 bytes at most).",
  InvalidRRtype: "This record type is not allowed here. NS records can only be set on a top-level name.",
  TooDeep: "Subnames can be at most 4 levels deep.",
  ZeroAddress: "Enter a valid address.",
};

function errorName(e: unknown): string | undefined {
  let cur: unknown = e;
  for (let i = 0; i < 6 && typeof cur === "object" && cur !== null; i++) {
    const c = cur as { data?: { errorName?: string }; cause?: unknown };
    if (c.data?.errorName) return c.data.errorName;
    cur = c.cause;
  }
  return undefined;
}

/** An error a person can act on: the contract's reason in plain words when there is one. */
export function friendlyError(e: unknown): string {
  const name = errorName(e);
  if (name && MESSAGES[name]) return MESSAGES[name];
  const text = errorText(e);
  if (/user rejected|user denied|rejected the request/i.test(text)) {
    return "You cancelled the request in your wallet. Nothing was sent.";
  }
  if (/insufficient funds/i.test(text)) return "Your wallet does not have enough ETH for this.";
  return text;
}
