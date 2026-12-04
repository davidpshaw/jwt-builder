export interface Config {
  port: number;
  keyDir: string;
  authSecret: string | undefined;
}

/**
 * Reads runtime configuration from environment variables.
 * @param env - process environment (PORT, KEY_DIR, AUTH_SECRET)
 * @returns validated configuration with defaults applied
 * @throws Error when PORT is not an integer between 1 and 65535
 */
export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const rawPort = env.PORT ?? '3000';
  const port = Number(rawPort);
  if (!/^\d+$/.test(rawPort) || port < 1 || port > 65535) {
    throw new Error(`Invalid PORT: ${rawPort}`);
  }
  return {
    port,
    keyDir: env.KEY_DIR || '/data/keys',
    authSecret: env.AUTH_SECRET || undefined,
  };
}
