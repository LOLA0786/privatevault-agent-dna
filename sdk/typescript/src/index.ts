// PrivateVault messages for TypeScript agents (ADR 0065): send a message
// through PrivateVault, and accept one only with its permit.

export {
  Messages,
  MessageError,
  MessageBlockedError,
  MessageHeldError,
  PrivateVaultUnavailableError,
  normalize,
  urlIsTrustworthy,
  type MessagesOptions,
  type SentMessage,
} from "./client.js";
export {
  MessageReceiver,
  MessageRefusedError,
  MemoryLedger,
  FileLedger,
  verifyMessageReceipts,
  receiptHash,
  messageDigest,
  MESSAGE_SPEC,
  PERMIT_SPEC,
  RECEIPT_SPEC,
  RECEIPTS_EXPORT_SPEC,
  NO_PERMIT,
  PERMIT_TAMPERED,
  PERMIT_UNTRUSTED,
  NOT_ALLOWED,
  CHANNEL_NOT_ACCEPTED,
  BODY_CHANGED,
  PERMIT_STALE,
  REPLAYED,
  type Accepted,
  type Receipt,
  type ReceiptItem,
  type ReceiverLedger,
  type ReceiverOptions,
} from "./receiver.js";
export { canonical, parse, pythonFloat, serialize, type Node } from "./json.js";
