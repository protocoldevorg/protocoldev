import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { IssuerWorkbench } from "./IssuerWorkbench";
import "./issuer.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode><IssuerWorkbench /></StrictMode>,
);
