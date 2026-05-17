const API_BASE = '/api/secguard';

const HTTP_MSG_MAP: Record<number, string> = {
  400: '请求参数有误，请检查输入内容',
  401: '登录已过期，请重新登录',
  403: '没有权限执行此操作',
  404: '请求的资源不存在',
  409: '数据冲突，请刷新后重试',
  422: '提交的数据格式不正确',
  429: '操作太频繁，请稍后重试',
  500: '服务器内部错误，请稍后重试',
  502: '服务器暂时不可用',
  503: '服务正在维护中',
};

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    credentials: 'include',
    ...options,
  });
  if (!res.ok) {
    let msg = HTTP_MSG_MAP[res.status] || `请求失败 (HTTP ${res.status})`;
    try {
      const err = await res.json();
      if (typeof err.detail === 'string') {
        msg = err.detail;
      } else if (Array.isArray(err.detail)) {
        const msgs = err.detail.map((e: any) => e.msg || JSON.stringify(e));
        msg = msgs.join('；');
      } else if (err.message && typeof err.message === 'string') {
        msg = err.message;
      } else if (err.detail && typeof err.detail === 'string') {
        msg = err.detail;
      }
    } catch {}
    throw new Error(msg);
  }
  return res.json();
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  let msg = HTTP_MSG_MAP[res.status] || fallback || `请求失败 (HTTP ${res.status})`;
  try {
    const err = await res.json();
    if (typeof err.detail === 'string') {
      msg = err.detail;
    } else if (Array.isArray(err.detail)) {
      msg = err.detail.map((e: any) => e.msg || JSON.stringify(e)).join('；');
    } else if (typeof err.message === 'string') {
      msg = err.message;
    }
  } catch {}
  return msg;
}

export const authApi = {
  login: (username: string, password: string) =>
    request<{ success: boolean; message: string; user_id: number; username: string; is_staff: boolean }>('/auth/login', {
      method: 'POST', body: JSON.stringify({ username, password }),
    }),
  register: (data: { username: string; password: string; email?: string }) =>
    request<{ success: boolean; message: string; user_id: number; username: string; is_staff: boolean }>('/auth/register', {
      method: 'POST', body: JSON.stringify(data),
    }),
  logout: () => request<{ success: boolean }>('/auth/logout', { method: 'POST' }),
  me: () => request<{ id: number; username: string; email: string; is_staff: boolean; team_id: number | null; team_name: string | null; role: string | null }>('/auth/me'),
  check: () => request<{ authenticated: boolean; user_id: number | null; username: string | null; is_staff: boolean; team_id: number | null; team_name: string | null; role: string | null }>('/auth/check'),
};

export const reportApi = {
  list: (params?: Record<string, string | number>) => {
    const qs = new URLSearchParams(params as Record<string, string>).toString();
    return request<{ items: any[]; total_count: number; personal_count: number; team_count: number; page: number; per_page: number }>(`/reports${qs ? `?${qs}` : ''}`);
  },
  get: (vulnId: string) => request<any>(`/reports/${vulnId}`),
  create: (data: any) => request<any>('/reports', { method: 'POST', body: JSON.stringify(data) }),
  createWithAttachments: async (data: any, files: File[]) => {
    const formData = new FormData();
    Object.entries(data).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        formData.append(key, String(value));
      }
    });
    files.forEach(file => formData.append('attachments', file));
    const res = await fetch(`${API_BASE}/reports/with-attachments`, {
      method: 'POST',
      body: formData,
      credentials: 'include',
    });
    if (!res.ok) {
      throw new Error(await readErrorMessage(res, '提交漏洞报告失败'));
    }
    return res.json();
  },
  update: (vulnId: string, data: any) => request<any>(`/reports/${vulnId}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (vulnId: string) => request<{ success: boolean }>(`/reports/${vulnId}`, { method: 'DELETE' }),
  assign: (vulnId: string, assigneeId: number, comment?: string) =>
    request<any>(`/reports/${vulnId}/assign`, { method: 'POST', body: JSON.stringify({ assignee_id: assigneeId, comment }) }),
  transition: (vulnId: string, action: string, comment?: string) =>
    request<any>(`/reports/${vulnId}/transition`, { method: 'POST', body: JSON.stringify({ action, comment }) }),
  auditLogs: (vulnId: string) => request<any[]>(`/reports/${vulnId}/audit-logs`),
  checkDuplicate: (data: any) => request<any>('/reports/check-duplicate', { method: 'POST', body: JSON.stringify(data) }),
  export: async (params?: Record<string, string>, download?: boolean) => {
    const res = await fetch(`${API_BASE}/reports-export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify(params || { format: 'pdf' }),
    });
    if (!res.ok) {
      let msg = '导出失败';
      try { const e = await res.json(); msg = e.detail || msg; } catch {}
      throw new Error(msg);
    }
    if (download) {
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `secguard-report-${new Date().toISOString().substring(0, 10)}.${params?.format === 'pdf' ? 'pdf' : 'html'}`;
      a.click();
      URL.revokeObjectURL(url);
      return { items: [], total_count: 0, summary: {} };
    }
    return res.json();
  },
};

export const statsApi = {
  overview: () => request<any>('/statistics/overview'),
};

export const auditApi = {
  list: (params?: Record<string, string | number>) => {
    const qs = new URLSearchParams(params as Record<string, string>).toString();
    return request<any[]>(`/audit-logs${qs ? `?${qs}` : ''}`);
  },
};

export const SEVERITY_MAP: Record<string, { label: string; color: string; bg: string; border: string; shadow: string; badge: string }> = {
  critical: {
    label: '极危',
    color: 'text-red-400',
    bg: 'bg-red-500',
    border: 'border-red-500/50',
    shadow: 'shadow-red-500/20',
    badge: 'bg-red-500/20 text-red-300 border-red-500/30'
  },
  high: {
    label: '高危',
    color: 'text-orange-400',
    bg: 'bg-orange-500',
    border: 'border-orange-500/50',
    shadow: 'shadow-orange-500/20',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/30'
  },
  medium: {
    label: '中危',
    color: 'text-yellow-400',
    bg: 'bg-yellow-500',
    border: 'border-yellow-500/50',
    shadow: 'shadow-yellow-500/20',
    badge: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30'
  },
  low: {
    label: '低危',
    color: 'text-green-400',
    bg: 'bg-green-500',
    border: 'border-green-500/50',
    shadow: 'shadow-green-500/20',
    badge: 'bg-green-500/20 text-green-300 border-green-500/30'
  },
};

export const STATUS_MAP: Record<string, { label: string; color: string }> = {
  pending: { label: '待分派', color: 'text-red-400' },
  processing: { label: '处理中', color: 'text-yellow-400' },
  fixed: { label: '已修复', color: 'text-green-400' },
  reviewing: { label: '已复核', color: 'text-blue-400' },
  closed: { label: '已关闭', color: 'text-gray-400' },
};

export const scansApi = {
  list: (params?: Record<string, string | number>) => {
    const qs = new URLSearchParams(params as Record<string, string>).toString();
    return request<{ items: any[]; total_count: number; personal_count: number; team_count: number; page: number; per_page: number }>(`/scans${qs ? `?${qs}` : ''}`);
  },
  create: (data: {
    target: string;
    scanner_type: string;
    thread_count?: number;
    parallel_modules?: number;
    hardware_usage?: string;
    selected_modules?: string;
    timeout_minutes?: number;
  }) =>
    request<any>('/scans', { method: 'POST', body: JSON.stringify(data) }),
  delete: (id: number) =>
    request<any>(`/scans/${id}`, { method: 'DELETE' }),
  cancel: (id: number) =>
    request<any>(`/scans/${id}/cancel`, { method: 'POST' }),
  retry: (id: number) =>
    request<any>(`/scans/${id}/retry`, { method: 'POST' }),
  batchDelete: (ids: (number | string)[]) =>
    request<{ success: boolean; deleted: number; skipped: number; message: string }>('/scans/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ scan_ids: ids.map(Number).filter(id => !isNaN(id)) })
    }),
};

export const assetsApi = {
  list: (params?: Record<string, string>) => {
    const qs = params ? new URLSearchParams(params).toString() : '';
    return request<{ items: any[]; total_count: number; personal_count: number; team_count: number; page: number; per_page: number }>(`/assets${qs ? `?${qs}` : ''}`);
  },
  delete: (target: string) =>
    request<{ success: boolean; deleted: number; skipped: number; message: string }>('/assets/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ targets: [target] })
    }),
  batchDelete: (targets: string[]) =>
    request<{ success: boolean; deleted: number; skipped: number; message: string }>('/assets/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ targets })
    }),
};

export const reportsApi = {
  list: (params?: Record<string, string | number>) => {
    const qs = params ? '?' + new URLSearchParams(params as any).toString() : '';
    return request<{ items: any[]; total_count: number; page: number; per_page: number }>(`/reports${qs}`);
  },
  getDetail: (vulnId: string) => request<any>(`/reports/${vulnId}`),
  delete: (vulnId: string) =>
    request<{ success: boolean; message: string }>(`/reports/${vulnId}`, { method: 'DELETE' }),
  batchDelete: (ids: (number | string)[]) =>
    request<{ success: boolean; deleted: number; skipped: number; message: string }>('/reports/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ report_ids: ids.map(String) })
    }),
};

export const teamsApi = {
  list: (search?: string) => {
    const qs = search ? `?search=${encodeURIComponent(search)}` : '';
    return request<{ items: { id: number; name: string; member_count: number; admin_name: string }[] }>(`/teams${qs}`);
  },
  members: () => request<{ items: any[]; team_id: number; team_name: string }>('/teams/members'),
  pending: () => request<{ items: any[] }>('/teams/pending'),
  handleMember: (memberId: number, data: { action: string; role?: string }) =>
    request<any>(`/teams/members/${memberId}/handle`, { method: 'POST', body: JSON.stringify(data) }),
  kick: (memberId: number) =>
    request<any>(`/teams/members/${memberId}/kick`, { method: 'POST' }),
  invite: (username: string) =>
    request<any>('/teams/invite', { method: 'POST', body: JSON.stringify({ username }) }),
  acceptInvite: () => request<any>('/teams/accept-invite', { method: 'POST' }),
  declineInvite: () => request<any>('/teams/decline-invite', { method: 'POST' }),
  pendingInvitation: () => request<{ has_pending: boolean; team_id?: number; team_name?: string }>('/teams/pending-invitation'),
  
  // [单团队模式] 已移除以下多团队接口：
  // - myTeams(): 获取所有团队列表（不再支持）
  // - switchTeam(): 切换团队（不再支持）
  // 替代方案：使用 getMyTeam() 获取当前唯一团队信息
  
  adminDashboard: () => request<{ teams: any[]; users_without_team: any[] }>('/admin/global-dashboard'),
  adminUpdateTeam: (teamId: number, data: { name?: string; admin_user_id?: number }) =>
    request<any>(`/admin/teams/${teamId}`, { method: 'PATCH', body: JSON.stringify(data) }),
  adminDeleteTeam: (teamId: number) =>
    request<any>(`/admin/teams/${teamId}`, { method: 'DELETE' }),
  adminAddTeamMember: (teamId: number, data: { user_id?: number; username?: string; role: string }) =>
    request<any>(`/admin/teams/${teamId}/members`, { method: 'POST', body: JSON.stringify(data) }),
  adminUpdateTeamMember: (teamId: number, memberId: number, data: { role: string }) =>
    request<any>(`/admin/teams/${teamId}/members/${memberId}`, { method: 'PATCH', body: JSON.stringify(data) }),
  adminRemoveTeamMember: (teamId: number, memberId: number) =>
    request<any>(`/admin/teams/${teamId}/members/${memberId}`, { method: 'DELETE' }),
  adminUpdateUser: (userId: number, data: { username?: string; email?: string; is_active?: boolean; is_staff?: boolean }) =>
    request<any>(`/admin/users/${userId}`, { method: 'PATCH', body: JSON.stringify(data) }),
  adminSetUserTeam: (userId: number, data: { team_id: number | null; role: string }) =>
    request<any>(`/admin/users/${userId}/team`, { method: 'POST', body: JSON.stringify(data) }),
  adminResetPassword: (userId: number, password: string) =>
    request<any>(`/admin/users/${userId}/reset-password`, { method: 'POST', body: JSON.stringify({ password }) }),
  adminDeleteUser: (userId: number) =>
    request<any>(`/admin/users/${userId}`, { method: 'DELETE' }),
  create: (name: string) =>
    request<any>('/teams/create', { method: 'POST', body: JSON.stringify({ name }) }),
  join: (teamId: number) =>
    request<any>('/teams/join', { method: 'POST', body: JSON.stringify({ team_id: teamId }) }),
  leave: () =>
    request<any>('/teams/leave', { method: 'POST', body: JSON.stringify({ confirm: true }) }),
  dissolve: () =>
    request<any>('/teams/dissolve', { method: 'POST' }),
  getMyTeam: () =>
    request<{ has_team: boolean; team?: any; membership?: any; members?: any[]; message?: string; mode?: string }>('/teams/my-team'),
};

export const attachmentApi = {
  list: (vulnId: string) => request<any[]>(`/reports/${vulnId}/attachments`),
  upload: async (vulnId: string, file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await fetch(`/api/secguard/reports/${vulnId}/attachments`, {
      method: 'POST',
      body: formData,
      credentials: 'include',
    });
    if (!res.ok) {
      throw new Error(await readErrorMessage(res, '附件上传失败'));
    }
    return res.json();
  },
  downloadUrl: (attachmentId: number) => `/api/secguard/attachments/${attachmentId}/download`,
  delete: (attachmentId: number) =>
    request<{ success: boolean }>(`/attachments/${attachmentId}`, { method: 'DELETE' }),
};

export const notificationApi = {
  list: (params?: Record<string, string>) =>
    request<{ items: any[]; total_count: number; unread_count: number }>(
      `/notifications?${new URLSearchParams(params || {})}`
    ),
  markRead: (id: number) =>
    request<{ success: boolean }>(`/notifications/${id}/read`, { method: 'POST' }),
  markAllRead: () =>
    request<{ success: boolean }>('/notifications/read-all', { method: 'POST' }),
  unreadCount: () =>
    request<{ unread_count: number }>('/notifications/unread-count'),
};
