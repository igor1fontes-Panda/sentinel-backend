import { pool } from "../db/pool.js";

export async function audit(
  actorId: string | null,
  action: string,
  resource?: string,
  resourceId?: string,
  ip?: string,
  metadata: Record<string, unknown> = {},
): Promise<void> {
  try {
    await pool.query(
      `INSERT INTO audit_log (actor_id, action, resource, resource_id, ip, metadata)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [actorId, action, resource ?? null, resourceId ?? null, ip ?? null, metadata],
    );
  } catch {
    // audit must never break the request
  }
}
