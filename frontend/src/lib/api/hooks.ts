import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api, ApiError, type DiffParams, type FindingFilters, type GraphParams } from "./client";
import { subscribeProgress } from "./events";
import type { InvestigationDetail, InvestigationStatus } from "./types";

const POLL_MS = 1000;

export function isActive(status: InvestigationStatus | undefined): boolean {
  return status === "pending" || status === "running";
}

export function useInvestigationList(limit = 100, offset = 0) {
  return useQuery({
    queryKey: ["investigations", limit, offset],
    queryFn: () => api.listInvestigations(limit, offset),
    placeholderData: keepPreviousData,
    // Poll only while something on this page is still running.
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => isActive(item.status)) ? POLL_MS : false,
  });
}

export function useInvestigation(id: string | undefined) {
  return useQuery({
    queryKey: ["investigation", id],
    queryFn: () => api.getInvestigation(id ?? ""),
    // No polling: `useInvestigationEvents` keeps a running scan up to date.
    enabled: Boolean(id),
    retry: (count, error) => !(error instanceof ApiError && error.status < 500) && count < 2,
  });
}

/** Streams live progress into the investigation query while the scan is running. */
export function useInvestigationEvents(id: string | undefined, active: boolean) {
  const client = useQueryClient();
  const [connected, setConnected] = useState(true);

  useEffect(() => {
    if (!id || !active) return;
    const key = ["investigation", id];
    const stop = subscribeProgress(id, {
      onConnection: setConnected,
      onProgress: ({ status, progress, collectors, tier2 }) => {
        client.setQueryData<InvestigationDetail>(
          key,
          (old) =>
            old && {
              ...old,
              status,
              progress,
              collectors,
              // The full audit comes with the result; live, only its outcome changes.
              tier2: old.tier2 && tier2 ? { ...old.tier2, ...tier2 } : old.tier2,
            },
        );
      },
      onEnd: async () => {
        // Grades and facts only come with the full result.
        await client.invalidateQueries({ queryKey: key });
        for (const queryKey of [
          ["investigations"],
          ["findings", id],
          ["subdomains", id],
          ["graph", id],
          ["diff", id],
          ["report", id],
          ["history"],
        ]) {
          void client.invalidateQueries({ queryKey });
        }
        return !isActive(client.getQueryData<InvestigationDetail>(key)?.status);
      },
    });
    return () => {
      stop();
      setConnected(true);
    };
  }, [id, active, client]);

  return connected;
}

/** Every subdomain of a finished scan; the table filters and sorts them locally. */
export function useSubdomains(id: string) {
  return useQuery({
    queryKey: ["subdomains", id],
    queryFn: () => api.listSubdomains(id),
    staleTime: 5 * 60_000,
  });
}

export function useFindings(id: string, filters: FindingFilters, enabled: boolean) {
  return useQuery({
    queryKey: ["findings", id, filters],
    queryFn: () => api.listFindings(id, filters),
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useCreateInvestigation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: api.createInvestigation,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["eligibility"] });
      return client.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

/** Asks a running scan to stop; the live events then bring the final state. */
export function useStopInvestigation(id: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => api.stopInvestigation(id),
    onSuccess: () => client.invalidateQueries({ queryKey: ["investigation", id] }),
  });
}

/** Deletes a finished scan; every view that could show it is refreshed. */
export function useDeleteInvestigation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: api.deleteInvestigation,
    onSuccess: async (_result, id) => {
      for (const key of ["investigation", "findings", "subdomains", "graph", "diff", "report"]) {
        client.removeQueries({ queryKey: [key, id] });
      }
      void client.invalidateQueries({ queryKey: ["history"] });
      void client.invalidateQueries({ queryKey: ["diff"] });
      await client.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

export function useVerifications() {
  return useQuery({ queryKey: ["verifications"], queryFn: api.listVerifications });
}

/** Mutations that change one verification refresh the list and the Tier 2 checks. */
function useVerificationMutation<T>(mutationFn: (domain: string) => Promise<T>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn,
    onSuccess: async () => {
      void client.invalidateQueries({ queryKey: ["eligibility"] });
      await client.invalidateQueries({ queryKey: ["verifications"] });
    },
  });
}

export const useCreateVerification = () => useVerificationMutation(api.createVerification);
export const useVerifyDomain = () => useVerificationMutation(api.verifyDomain);
export const useRevokeVerification = () => useVerificationMutation(api.revokeVerification);

/** Whether a Tier 2 scan of `domain` may start, and what it would do. */
export function useTier2Eligibility(domain: string) {
  return useQuery({
    queryKey: ["eligibility", domain],
    queryFn: () => api.getEligibility(domain),
    enabled: domain.length > 0,
    staleTime: 30_000,
    retry: retryServerErrors,
  });
}

/** The footprint graph; the previous graph stays on screen while a group opens or closes. */
export function useGraph(id: string, params: GraphParams) {
  return useQuery({
    queryKey: ["graph", id, params],
    queryFn: () => api.getGraph(id, params),
    placeholderData: keepPreviousData,
    staleTime: 5 * 60_000,
  });
}

/** A 4xx answer (no previous scan, other domain…) will not change on retry. */
const retryServerErrors = (count: number, error: Error) =>
  !(error instanceof ApiError && error.status < 500) && count < 2;

/** What changed since another scan of the same domain; computed by the API on request. */
export function useDiff(id: string, params: DiffParams, enabled = true) {
  return useQuery({
    queryKey: ["diff", id, params],
    queryFn: () => api.getDiff(id, params),
    placeholderData: keepPreviousData,
    staleTime: 5 * 60_000,
    retry: retryServerErrors,
    enabled,
  });
}

export function useDomainHistory(domain: string) {
  return useQuery({
    queryKey: ["history", domain],
    queryFn: () => api.getHistory(domain),
    staleTime: 60_000,
  });
}

export function useReport(id: string | undefined) {
  return useQuery({
    queryKey: ["report", id],
    queryFn: () => api.getReport(id ?? ""),
    enabled: Boolean(id),
    staleTime: 5 * 60_000,
    retry: retryServerErrors,
  });
}
