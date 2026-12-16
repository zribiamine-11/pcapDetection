import { createContext, useContext } from "react";
import usePoll from "../hooks/usePoll";
import { getStatus } from "../services/api";

const StatusContext = createContext({ data: null, error: null });

// One /api/status poll for the whole app (sidebar indicator + dashboard cards).
export function StatusProvider({ children }) {
  const status = usePoll(getStatus, 2000);
  return <StatusContext.Provider value={status}>{children}</StatusContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export const useStatus = () => useContext(StatusContext);
