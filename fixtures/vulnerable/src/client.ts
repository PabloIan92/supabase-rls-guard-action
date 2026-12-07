// Intentionally vulnerable client fixture for CI dogfooding (no real secrets)
export const demoConfig = {
  roleHint: 'service_role',
};

export async function runDeletedRpc(supabase: { rpc: (fn: string) => Promise<unknown> }) {
  return supabase.rpc('legacy_deleted_rpc');
}
