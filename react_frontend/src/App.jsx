import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { StatusProvider } from "./context/StatusContext";
import About from "./pages/About";
import Alerts from "./pages/Alerts";
import Blocked from "./pages/Blocked";
import Dashboard from "./pages/Dashboard";
import "./styles/app.css";

function App() {
  return (
    <StatusProvider>
      <BrowserRouter>
        <Layout>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/ips" element={<Blocked />} />
            <Route path="/about" element={<About />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      </BrowserRouter>
    </StatusProvider>
  );
}

export default App;
