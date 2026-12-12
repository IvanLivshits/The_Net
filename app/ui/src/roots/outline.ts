import type { Root } from "./generate";

function fixed(value: number): string {
  return value.toFixed(1);
}

export function outline(root: Root): string {
  const { nodes } = root;
  const left: string[] = [];
  const right: string[] = [];

  nodes.forEach((node, i) => {
    const before = nodes[i - 1] ?? node;
    const after = nodes[i + 1] ?? node;
    const dx = after.x - before.x;
    const dy = after.y - before.y;
    const length = Math.hypot(dx, dy) || 1;
    const half = node.width / 2;
    const nx = (-dy / length) * half;
    const ny = (dx / length) * half;
    left.push(`${fixed(node.x + nx)} ${fixed(node.y + ny)}`);
    right.push(`${fixed(node.x - nx)} ${fixed(node.y - ny)}`);
  });

  return `M${left.join("L")}L${right.reverse().join("L")}Z`;
}
