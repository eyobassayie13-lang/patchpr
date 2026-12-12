"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { api, SignedOutError } from "./api";

export interface Resource<T> {
  data: T | null;
  error: string;
  loading: boolean; // first load still in flight
  loadedAt: Date | null; // last completed request (success or failure)
  reload: () => void;
}

/**
 * Loads a /api/* resource, reloads when `refreshKey` changes or reload() is called, and polls
 * only while `pollDelay(data)` returns a number. A failed poll keeps the last good data and is
 * retried on the same schedule. Polling pauses while the tab is hidden and every timer and
 * listener is removed on unmount.
 */
export function useResource<T>(
  path: string,
  refreshKey: number,
  onSignedOut: () => void,
  pollDelay: (data: T | null) => number | null = () => null,
): Resource<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loadedAt, setLoadedAt] = useState<Date | null>(null);
  const [version, setVersion] = useState(0);
  const pollRef = useRef(pollDelay);
  const signedOutRef = useRef(onSignedOut);

  useEffect(() => {
    pollRef.current = pollDelay;
    signedOutRef.current = onSignedOut;
  });

  useEffect(() => {
    let cancelled = false;
    api<T>(path)
      .then((result) => {
        if (cancelled) return;
        if (result.ok) {
          setData(result.data);
          setError("");
        } else {
          setError(result.error);
        }
        setLoadedAt(new Date());
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof SignedOutError) signedOutRef.current();
        else {
          setError("Something went wrong. Please refresh.");
          setLoadedAt(new Date());
        }
      });
    return () => {
      cancelled = true;
    };
  }, [path, refreshKey, version]);

  useEffect(() => {
    if (loadedAt === null) return;
    const delay = pollRef.current(data);
    if (delay === null) return; // nothing in progress: stop polling
    const bump = () => setVersion((v) => v + 1);
    const onVisible = () => {
      if (!document.hidden) {
        document.removeEventListener("visibilitychange", onVisible);
        bump();
      }
    };
    const timer = setTimeout(() => {
      if (document.hidden) document.addEventListener("visibilitychange", onVisible);
      else bump();
    }, delay);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [data, loadedAt]);

  const reload = useCallback(() => setVersion((v) => v + 1), []);
  return { data, error, loading: loadedAt === null, loadedAt, reload };
}

/** Runs a mutation; returns its error text ("" on success) and signs out on 401. */
export async function mutate<T>(
  onSignedOut: () => void,
  path: string,
  init: { method: string; body?: unknown },
): Promise<{ error: string; data: T | null }> {
  try {
    const result = await api<T>(path, init);
    return result.ok ? { error: "", data: result.data } : { error: result.error, data: null };
  } catch (err) {
    if (err instanceof SignedOutError) {
      onSignedOut();
      return { error: "Your session ended. Please sign in again.", data: null };
    }
    return { error: "Something went wrong. Please try again.", data: null };
  }
}

/** A success message that clears itself after a few seconds. */
export function useFlash(ms = 4000): [string, (message: string) => void] {
  const [message, setMessage] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  const show = useCallback(
    (text: string) => {
      if (timer.current) clearTimeout(timer.current);
      setMessage(text);
      timer.current = setTimeout(() => setMessage(""), ms);
    },
    [ms],
  );
  return [message, show];
}
