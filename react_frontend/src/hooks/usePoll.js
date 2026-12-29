import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Call `fetcher` now and every `interval` ms. Returns { data, error, refresh }.
 * Keeps the last good data when a request fails (the IDS may be restarting).
 */
export default function usePoll(fetcher, interval = 2000, deps = []) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  const refresh = useCallback(async () => {
    try {
      setData(await fetcherRef.current());
      setError(null);
    } catch (e) {
      setError(e.message || "IDS unreachable");
    }
  }, []);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, interval);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refresh, interval, ...deps]);

  return { data, error, refresh };
}
