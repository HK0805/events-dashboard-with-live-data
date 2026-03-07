export function logInfo(message) {
  console.log(`[INFO] ${message}`);
}

export function logError(message, error) {
  console.error(`[ERROR] ${message}`, error);
}
