export interface TreeNode {
  id: string;
  label: string;
  /** 자식이 있으면 배열. 아직 안 불러온 자식은 lazy: true로 두고 loadChildren으로 받는다. */
  children?: TreeNode[];
  lazy?: boolean;
  /** 보조 설명(오른쪽 회색 글자). */
  meta?: string;
}

export interface FlatNode { node: TreeNode; depth: number; parent: string | null; index: number; setSize: number }

/** 펼친 노드만 따라가며 화면에 보일 순서로 편다. */
export function flatten(nodes: TreeNode[], expanded: ReadonlySet<string>, depth = 0, parent: string | null = null, out: FlatNode[] = []): FlatNode[] {
  nodes.forEach((node, index) => {
    out.push({ node, depth, parent, index, setSize: nodes.length });
    if (node.children && expanded.has(node.id)) flatten(node.children, expanded, depth + 1, node.id, out);
  });
  return out;
}
