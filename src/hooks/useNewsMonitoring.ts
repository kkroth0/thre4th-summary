import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/contexts/AuthContext";
import { fetchNewsMonitoring, saveNewsMonitoring, type NewsMonitoringPreferences } from "@/services/threatApi";

export function useNewsMonitoring(enabled = true) {
  const { auth } = useAuth();
  const client = useQueryClient();
  const queryKey = ["news-monitoring", auth.login ?? ""];
  const query = useQuery({ queryKey, queryFn: ({ signal }) => fetchNewsMonitoring(signal), enabled: enabled && auth.authenticated, retry: 1, staleTime: 60000 });
  const save = async (preferences: Pick<NewsMonitoringPreferences, "mode" | "vendorIds">) => {
    const result = await saveNewsMonitoring(preferences);
    client.setQueryData(queryKey, { vendors: query.data?.vendors ?? [], preferences: result.preferences });
    return result.preferences;
  };
  return { ...query, save };
}
