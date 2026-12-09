import "reflect-metadata";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app";
import "../../../packages/brand/workbench.css";

const root = document.getElementById("root");
if (!root) throw new Error("Protocol Toolbox root element was not found.");

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>
);
