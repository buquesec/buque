/** Org-unit tree helpers for pickers and list filters. */

export type OrgRef = {
  id: number
  name: string
  parentId?: number | null
}

export type OrgTreeNode = {
  value: number
  label: string
  children?: OrgTreeNode[]
}

export type OrgTreeFilterExtra = {
  ancestorLabels?: string[]
  data?: { label?: string }
  parent?: OrgTreeFilterExtra
}

/** Build `{ value, label, children }[]` for `el-tree-select`, same shape as Users.vue. */
export function orgTree(orgs: OrgRef[]): OrgTreeNode[] {
  const nodes = new Map<number, OrgTreeNode>()
  for (const o of orgs) {
    nodes.set(o.id, { value: o.id, label: o.name, children: [] })
  }
  const roots: OrgTreeNode[] = []
  for (const o of orgs) {
    const node = nodes.get(o.id)!
    if (o.parentId && nodes.has(o.parentId)) {
      nodes.get(o.parentId)!.children!.push(node)
    } else {
      roots.push(node)
    }
  }
  const prune = (list: OrgTreeNode[]) => {
    for (const n of list) {
      if (n.children && n.children.length) prune(n.children)
      else delete n.children
    }
  }
  prune(roots)
  return roots
}

/** Inclusive set: `rootId` and every descendant. */
export function descendantIds(orgs: OrgRef[], rootId: number): Set<number> {
  const childrenMap = new Map<number, number[]>()
  for (const o of orgs) {
    if (!o.parentId) continue
    const list = childrenMap.get(o.parentId) || []
    list.push(o.id)
    childrenMap.set(o.parentId, list)
  }
  const out = new Set<number>()
  const walk = (id: number) => {
    if (out.has(id)) return
    out.add(id)
    for (const c of childrenMap.get(id) || []) walk(c)
  }
  walk(rootId)
  return out
}

/** True when the row's dept is `selectedId` or a descendant. Empty selection matches all. */
export function deptInSubtree(
  orgs: OrgRef[],
  selectedId: number | null | undefined,
  rowDeptId: number | null | undefined,
): boolean {
  if (selectedId == null) return true
  if (rowDeptId == null) return false
  return descendantIds(orgs, selectedId).has(rowDeptId)
}

function labelMatches(label: string | undefined, kw: string): boolean {
  return (label || '').toLowerCase().includes(kw)
}

function descendantLabelMatches(node: { children?: OrgTreeNode[] }, kw: string): boolean {
  for (const child of node.children || []) {
    if (labelMatches(child.label, kw) || descendantLabelMatches(child, kw)) return true
  }
  return false
}

function collectAncestorLabels(extra?: OrgTreeFilterExtra): string[] {
  if (!extra) return []
  if (extra.ancestorLabels?.length) return extra.ancestorLabels
  const labels: string[] = []
  const seen = new Set<OrgTreeFilterExtra>()
  let cur: OrgTreeFilterExtra | undefined = extra.parent
  while (cur && !seen.has(cur)) {
    seen.add(cur)
    if (cur.data?.label) labels.push(cur.data.label)
    cur = cur.parent
  }
  return labels
}

/**
 * `el-tree-select` `filter-node-method`: keep a node if the keyword matches
 * its own name, an ancestor, or any descendant.
 */
export function filterOrgNode(
  keyword: string,
  node: { label?: string; children?: OrgTreeNode[] },
  extra?: OrgTreeFilterExtra,
): boolean {
  const kw = (keyword || '').trim().toLowerCase()
  if (!kw) return true
  if (labelMatches(node.label, kw)) return true
  if (collectAncestorLabels(extra).some((label) => labelMatches(label, kw))) return true
  return descendantLabelMatches(node, kw)
}
