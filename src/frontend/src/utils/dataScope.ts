import type { AppSubsystem, AppSystem, ProjectAsset } from '@/api/asset'
import type { MeResponse } from '@/api/system'

export type DataScope = MeResponse['dataScope']

export function isAllDataScope(scope?: DataScope | null): boolean {
  return !scope || scope.all === true
}

export function projectInScope(
  scope: DataScope | undefined,
  p: ProjectAsset,
  systems?: AppSystem[],
): boolean {
  if (isAllDataScope(scope) || !scope) return true
  if (scope.projectIds?.includes(p.id)) return true
  if (p.ownerDeptId != null && !!scope.orgUnitIds?.includes(p.ownerDeptId)) return true
  if (p.appSystemIds?.some((id) => !!scope.appSystemIds?.includes(id))) return true
  if (systems?.length && p.appSystemIds?.length) {
    const byId = new Map(systems.map((s) => [s.id, s]))
    return p.appSystemIds.some((id) => {
      const sys = byId.get(id)
      return !!sys && systemInScope(scope, sys)
    })
  }
  return false
}

export function systemInScope(scope: DataScope | undefined, s: AppSystem): boolean {
  if (isAllDataScope(scope) || !scope) return true
  if (scope.appSystemIds?.includes(s.id)) return true
  const dept = s.devDeptId ?? s.bizDeptId ?? s.deptId
  return dept != null && !!scope.orgUnitIds?.includes(dept)
}

export function subsystemInScope(
  scope: DataScope | undefined,
  s: AppSubsystem,
  parent?: AppSystem,
): boolean {
  if (isAllDataScope(scope) || !scope) return true
  if (scope.appSubsystemIds?.includes(s.id)) return true
  if (s.appSystemId && scope.appSystemIds?.includes(s.appSystemId)) return true
  const dept =
    s.devDeptId ?? s.bizDeptId ?? parent?.devDeptId ?? parent?.bizDeptId ?? parent?.deptId ?? s.deptId
  return dept != null && !!scope.orgUnitIds?.includes(dept)
}
