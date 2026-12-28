import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { CallWindow } from "./CallWindow";
import "./style.css";

const root = document.getElementById("app");
if (root !== null) {
  createRoot(root).render(
    <StrictMode>
      <CallWindow />
    </StrictMode>,
  );
}
