import React from "react";
import {
  View,
  Text,
  ScrollView,
  StyleSheet,
  RefreshControl,
} from "react-native";
import { useQuery } from "@tanstack/react-query";
import { getComplianceOverview, ComplianceSummary } from "../api/client";

function FrameworkCard({
  name,
  summary,
}: {
  name: string;
  summary: ComplianceSummary;
}) {
  const pct = summary.compliance_pct;
  const color = pct >= 80 ? "#22c55e" : pct >= 60 ? "#eab308" : "#ef4444";

  return (
    <View style={styles.card}>
      <View style={styles.cardHeader}>
        <Text style={styles.cardName}>{name}</Text>
        <Text style={[styles.cardPct, { color }]}>{pct}%</Text>
      </View>

      <View style={styles.progressBar}>
        <View
          style={[
            styles.progressFill,
            { width: `${pct}%` as any, backgroundColor: color },
          ]}
        />
      </View>

      <View style={styles.statsRow}>
        <View style={styles.statItem}>
          <Text style={[styles.statNum, { color: "#22c55e" }]}>{summary.pass}</Text>
          <Text style={styles.statLbl}>Pass</Text>
        </View>
        <View style={styles.statItem}>
          <Text style={[styles.statNum, { color: "#eab308" }]}>{summary.warn}</Text>
          <Text style={styles.statLbl}>Warn</Text>
        </View>
        <View style={styles.statItem}>
          <Text style={[styles.statNum, { color: "#ef4444" }]}>{summary.fail}</Text>
          <Text style={styles.statLbl}>Fail</Text>
        </View>
        <View style={styles.statItem}>
          <Text style={styles.statNum}>{summary.total}</Text>
          <Text style={styles.statLbl}>Total</Text>
        </View>
      </View>
    </View>
  );
}

export function ComplianceScreen() {
  const { data, isLoading, refetch, isRefetching } = useQuery({
    queryKey: ["compliance"],
    queryFn: () => getComplianceOverview(720),
    refetchInterval: 300_000,
  });

  return (
    <ScrollView
      style={styles.container}
      refreshControl={
        <RefreshControl
          refreshing={isLoading || isRefetching}
          onRefresh={refetch}
          tintColor="#3b82f6"
        />
      }
    >
      <View style={styles.header}>
        <Text style={styles.headerTitle}>Compliance</Text>
        <Text style={styles.headerSubtitle}>Last 30 days</Text>
      </View>

      {isLoading ? (
        <Text style={styles.loading}>Loading...</Text>
      ) : (
        <View style={styles.content}>
          {data?.frameworks
            ? Object.entries(data.frameworks).map(([key, fw]) => (
                <FrameworkCard key={key} name={fw.name} summary={fw.summary} />
              ))
            : null}
        </View>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: "#0a0e1a" },
  header: {
    padding: 20,
    paddingTop: 12,
    borderBottomWidth: 1,
    borderBottomColor: "#1f2937",
  },
  headerTitle: { color: "#f9fafb", fontSize: 22, fontWeight: "700" },
  headerSubtitle: { color: "#6b7280", fontSize: 12, marginTop: 2 },
  loading: { color: "#9ca3af", textAlign: "center", marginTop: 40 },
  content: { padding: 16, gap: 16 },
  card: {
    backgroundColor: "#111827",
    borderRadius: 14,
    padding: 18,
    borderWidth: 1,
    borderColor: "#1f2937",
  },
  cardHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 12,
  },
  cardName: { color: "#f9fafb", fontSize: 15, fontWeight: "600", flex: 1 },
  cardPct: { fontSize: 22, fontWeight: "800" },
  progressBar: {
    height: 6,
    backgroundColor: "#1f2937",
    borderRadius: 3,
    overflow: "hidden",
    marginBottom: 16,
  },
  progressFill: { height: "100%", borderRadius: 3 },
  statsRow: { flexDirection: "row", justifyContent: "space-around" },
  statItem: { alignItems: "center" },
  statNum: { color: "#f9fafb", fontSize: 18, fontWeight: "700" },
  statLbl: { color: "#6b7280", fontSize: 11, marginTop: 2 },
});
