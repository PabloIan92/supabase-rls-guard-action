// Safe Supabase client fixture
export async function fetchProjectCount(supabase: { rpc: (fn: string) => Promise<unknown> }) {
  return supabase.rpc('get_project_count');
}
