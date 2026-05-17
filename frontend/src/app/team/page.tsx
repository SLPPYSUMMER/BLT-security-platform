'use client';

import { useEffect, useMemo, useState } from 'react';
import Sidebar from '@/components/Sidebar';
import Header from '@/components/Header';
import { teamsApi } from '@/services/api';
import { useAuth } from '@/contexts/AuthContext';
import {
  AlertCircle,
  AlertTriangle,
  Building,
  Check,
  Edit3,
  KeyRound,
  Loader2,
  LogOut,
  Mail,
  Plus,
  Search,
  Shield,
  Trash2,
  UserMinus,
  UserPlus,
  Users,
  X,
} from 'lucide-react';

const ROLE_OPTIONS = [
  { value: 'admin', label: '团队管理员' },
  { value: 'team_lead', label: '安全负责人' },
  { value: 'developer', label: '开发人员' },
  { value: 'observer', label: '安全测试员' },
];

const MEMBER_ROLE_OPTIONS = ROLE_OPTIONS.filter(option => option.value !== 'admin');

const ROLE_LABELS: Record<string, string> = {
  admin: '团队管理员',
  team_lead: '安全负责人',
  developer: '开发人员',
  observer: '安全测试员',
};

type AdminTeam = {
  id: number;
  name: string;
  admin_id?: number | null;
  admin_name?: string | null;
  member_count: number;
  members: any[];
};

function roleLabel(role: string) {
  return ROLE_LABELS[role] || role || '未分配';
}

export default function TeamPage() {
  const { user, refreshUser } = useAuth();
  const [members, setMembers] = useState<any[]>([]);
  const [pending, setPending] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<'members' | 'pending' | 'invite'>('members');
  const [inviteName, setInviteName] = useState('');
  const [inviting, setInviting] = useState(false);
  const [actionMsg, setActionMsg] = useState('');
  const [teamName, setTeamName] = useState('');
  const [joinTeamId, setJoinTeamId] = useState('');
  const [adminData, setAdminData] = useState<{ teams: AdminTeam[]; users_without_team: any[] } | null>(null);
  const [expandedTeam, setExpandedTeam] = useState<number | null>(null);
  const [hasPendingInvite, setHasPendingInvite] = useState(false);
  const [pendingInviteInfo, setPendingInviteInfo] = useState<any>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [adminBusy, setAdminBusy] = useState<string | null>(null);
  const [memberInputs, setMemberInputs] = useState<Record<number, { username: string; role: string }>>({});
  const [userSearch, setUserSearch] = useState('');

  const isAdmin = user?.raw_role === 'admin' || user?.is_staff;
  const hasTeam = !!user?.team_id;

  const showMsg = (msg: string) => {
    setActionMsg(msg);
    setTimeout(() => setActionMsg(''), 3500);
  };

  const loadAdminDashboard = async () => {
    const data = await teamsApi.adminDashboard();
    setAdminData(data);
  };

  useEffect(() => {
    const fetchData = async () => {
      setLoading(true);
      try {
        if (hasTeam) {
          const [m, p] = await Promise.all([
            teamsApi.members().catch(() => ({ items: [], team_id: 0, team_name: '' })),
            isAdmin ? teamsApi.pending().catch(() => ({ items: [] })) : Promise.resolve({ items: [] }),
          ]);
          setMembers(m.items || []);
          setPending(p.items || []);
        }
        if (user?.is_staff) {
          await loadAdminDashboard().catch(() => setAdminData({ teams: [], users_without_team: [] }));
        }
        const invite = await teamsApi.pendingInvitation().catch(() => ({ has_pending: false }));
        setHasPendingInvite(invite.has_pending);
        setPendingInviteInfo(invite);
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, [hasTeam, isAdmin, user?.is_staff]);

  const runAdminAction = async (key: string, action: () => Promise<any>) => {
    setAdminBusy(key);
    try {
      const result = await action();
      showMsg(result?.message || '操作成功');
      await loadAdminDashboard();
      await refreshUser();
    } catch (err: any) {
      showMsg(err.message || '操作失败');
    } finally {
      setAdminBusy(null);
    }
  };

  const handleApprove = async (id: number) => {
    try {
      await teamsApi.handleMember(id, { action: 'approve' });
      showMsg('已通过申请');
      setPending(items => items.filter(item => item.id !== id));
      const updated = await teamsApi.members().catch(() => ({ items: [] }));
      setMembers(updated.items || []);
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleReject = async (id: number) => {
    try {
      await teamsApi.handleMember(id, { action: 'reject' });
      showMsg('已拒绝申请');
      setPending(items => items.filter(item => item.id !== id));
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleKick = async (id: number) => {
    if (!confirm('确定要将该成员移出团队吗？')) return;
    try {
      await teamsApi.kick(id);
      showMsg('已移出团队');
      setMembers(items => items.filter(item => item.id !== id));
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleChangeRole = async (id: number, role: string) => {
    try {
      await teamsApi.handleMember(id, { action: 'change_role', role });
      showMsg('角色已更新');
      setMembers(items => items.map(item => item.id === id ? { ...item, role, role_label: roleLabel(role) } : item));
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleInvite = async () => {
    if (!inviteName.trim()) return;
    setInviting(true);
    try {
      await teamsApi.invite(inviteName.trim());
      showMsg(`已邀请 ${inviteName.trim()}，等待对方确认`);
      setInviteName('');
    } catch (err: any) {
      showMsg(err.message);
    } finally {
      setInviting(false);
    }
  };

  const handleCreateTeam = async () => {
    if (!teamName.trim()) {
      showMsg('请输入团队名称');
      return;
    }
    try {
      const result = await teamsApi.create(teamName.trim());
      showMsg(result.message || '团队创建成功');
      await refreshUser();
      setTeamName('');
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleJoinTeam = async () => {
    if (!joinTeamId) {
      showMsg('请输入团队 ID');
      return;
    }
    try {
      const result = await teamsApi.join(parseInt(joinTeamId, 10));
      showMsg(result.message || '申请已提交');
      setJoinTeamId('');
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleAcceptInvite = async () => {
    try {
      await teamsApi.acceptInvite();
      await refreshUser();
      showMsg('成功加入团队');
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleDeclineInvite = async () => {
    try {
      await teamsApi.declineInvite();
      showMsg('已拒绝邀请');
    } catch (err: any) {
      showMsg(err.message);
    }
  };

  const handleLeave = async () => {
    if (!confirm('确定要退出当前团队吗？退出后您将无法查看团队数据，但仍可看到自己创建的个人数据。')) return;
    setActionLoading(true);
    try {
      const result = await teamsApi.leave();
      await refreshUser();
      showMsg(result.message || '已成功退出团队');
      setTimeout(() => window.location.reload(), 1000);
    } catch (err: any) {
      showMsg(err.message || '退出失败');
    } finally {
      setActionLoading(false);
    }
  };

  const handleDissolve = async () => {
    const warning = members.length > 1
      ? `团队中还有 ${members.length - 1} 名其他成员。解散后所有成员都会被移出团队，此操作不可恢复。确定解散吗？`
      : '确定要解散团队吗？此操作不可恢复。';
    if (!confirm(warning)) return;
    if (!confirm('再次确认：确定要解散团队吗？')) return;
    setActionLoading(true);
    try {
      const result = await teamsApi.dissolve();
      await refreshUser();
      showMsg(result.message || '团队已解散');
      setTimeout(() => window.location.reload(), 1000);
    } catch (err: any) {
      showMsg(err.message || '解散失败');
    } finally {
      setActionLoading(false);
    }
  };

  const filteredUsers = useMemo(() => {
    const users = adminData?.users_without_team || [];
    const query = userSearch.trim().toLowerCase();
    if (!query) return users;
    return users.filter((item: any) =>
      item.username?.toLowerCase().includes(query) || item.email?.toLowerCase().includes(query)
    );
  }, [adminData?.users_without_team, userSearch]);

  const adminUserId = (item: any) => item.user_id || item.id;
  const isCurrentAdminUser = (item: any) => adminUserId(item) === user?.id;

  const editAdminUser = (item: any) => {
    const username = prompt('用户名', item.username);
    if (username === null) return;
    const email = prompt('邮箱', item.email || '');
    if (email === null) return;
    runAdminAction(`user-edit-${item.user_id || item.id}`, () =>
      teamsApi.adminUpdateUser(item.user_id || item.id, { username: username.trim(), email: email.trim() })
    );
  };

  const resetAdminUserPassword = (item: any) => {
    const password = prompt(`输入 ${item.username} 的新密码`);
    if (password) {
      runAdminAction(`user-password-${item.user_id || item.id}`, () =>
        teamsApi.adminResetPassword(item.user_id || item.id, password)
      );
    }
  };

  const deleteAdminUser = (item: any) => {
    if (isCurrentAdminUser(item)) {
      showMsg('不能删除当前登录的超级管理员');
      return;
    }
    if (confirm(`确定删除用户 ${item.username} 吗？此操作会删除该用户账号。`)) {
      runAdminAction(`user-delete-${item.user_id || item.id}`, () =>
        teamsApi.adminDeleteUser(item.user_id || item.id)
      );
    }
  };

  const toggleAdminUserActive = (item: any) => {
    if (isCurrentAdminUser(item) && item.is_active) {
      showMsg('不能禁用当前登录的超级管理员');
      return;
    }
    runAdminAction(`user-active-${item.user_id || item.id}`, () =>
      teamsApi.adminUpdateUser(item.user_id || item.id, { is_active: !item.is_active })
    );
  };

  if (loading) {
    return <div className="min-h-screen bg-dark-bg"><Sidebar /><div className="ml-64"><Header /><div className="flex items-center justify-center min-h-[60vh]"><Loader2 className="w-8 h-8 text-primary animate-spin" /></div></div></div>;
  }

  if (user?.is_staff) {
    return (
      <div className="min-h-screen bg-dark-bg">
        <Sidebar />
        <div className="ml-64">
          <Header />
          <main className="p-6 space-y-6">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h1 className="text-3xl font-bold text-white">团队与用户管理</h1>
                <p className="text-sm text-gray-400 mt-1">超级管理员全局操作台</p>
              </div>
              <button onClick={() => runAdminAction('refresh', loadAdminDashboard)} className="px-4 py-2 bg-dark-card border border-dark-border text-gray-300 rounded-lg hover:text-white hover:border-primary text-sm">
                刷新
              </button>
            </div>

            {actionMsg && <div className="bg-primary/10 border border-primary/30 text-primary px-4 py-3 rounded-lg text-sm">{actionMsg}</div>}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="bg-dark-card border border-dark-border rounded-lg p-5">
                <p className="text-xs text-gray-500 uppercase">团队总数</p>
                <p className="text-3xl font-bold text-white mt-2">{adminData?.teams?.length || 0}</p>
              </div>
              <div className="bg-dark-card border border-dark-border rounded-lg p-5">
                <p className="text-xs text-gray-500 uppercase">无团队用户</p>
                <p className="text-3xl font-bold text-white mt-2">{adminData?.users_without_team?.length || 0}</p>
              </div>
              <div className="bg-dark-card border border-dark-border rounded-lg p-5">
                <p className="text-xs text-gray-500 uppercase">团队成员</p>
                <p className="text-3xl font-bold text-white mt-2">{(adminData?.teams || []).reduce((sum, team) => sum + (team.member_count || 0), 0)}</p>
              </div>
            </div>

            <section className="space-y-4">
              <div className="flex items-center gap-2">
                <Building className="w-5 h-5 text-primary" />
                <h2 className="text-xl font-semibold text-white">团队列表</h2>
              </div>

              {(adminData?.teams || []).map(team => {
                const input = memberInputs[team.id] || { username: '', role: 'developer' };
                return (
                  <div key={team.id} className="bg-dark-card border border-dark-border rounded-lg overflow-hidden">
                    <div className="p-4 flex items-center justify-between gap-4">
                      <button onClick={() => setExpandedTeam(expandedTeam === team.id ? null : team.id)} className="text-left flex-1">
                        <h3 className="text-white font-semibold">{team.name}</h3>
                        <p className="text-xs text-gray-500 mt-1">ID {team.id} · 管理员 {team.admin_name || '未设置'} · {team.member_count} 名成员</p>
                      </button>
                      <div className="flex items-center gap-2">
                        <button onClick={() => {
                          const name = prompt('输入新的团队名称', team.name);
                          if (name && name.trim() && name !== team.name) {
                            runAdminAction(`team-name-${team.id}`, () => teamsApi.adminUpdateTeam(team.id, { name: name.trim() }));
                          }
                        }} className="p-2 text-gray-400 hover:text-white bg-dark-bg border border-dark-border rounded-lg" title="编辑团队名称">
                          <Edit3 className="w-4 h-4" />
                        </button>
                        <button onClick={() => {
                          const adminId = prompt('输入新团队管理员的用户 ID');
                          if (adminId) {
                            runAdminAction(`team-admin-${team.id}`, () => teamsApi.adminUpdateTeam(team.id, { admin_user_id: Number(adminId) }));
                          }
                        }} className="p-2 text-gray-400 hover:text-white bg-dark-bg border border-dark-border rounded-lg" title="转移管理员">
                          <Shield className="w-4 h-4" />
                        </button>
                        <button onClick={() => {
                          if (confirm(`确定解散团队 ${team.name} 吗？此操作不可恢复。`)) {
                            runAdminAction(`team-delete-${team.id}`, () => teamsApi.adminDeleteTeam(team.id));
                          }
                        }} className="p-2 text-red-400 hover:bg-red-500/10 border border-red-500/30 rounded-lg" title="解散团队">
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    {expandedTeam === team.id && (
                      <div className="border-t border-dark-border p-4 space-y-4">
                        <div className="grid grid-cols-1 md:grid-cols-[1fr_180px_auto] gap-3">
                          <input value={input.username} onChange={(event) => setMemberInputs(items => ({ ...items, [team.id]: { ...input, username: event.target.value } }))}
                            placeholder="输入用户名添加成员" className="px-3 py-2 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary" />
                          <select value={input.role} onChange={(event) => setMemberInputs(items => ({ ...items, [team.id]: { ...input, role: event.target.value } }))}
                            className="px-3 py-2 bg-dark-bg border border-dark-border rounded-lg text-white">
                            {ROLE_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
                          </select>
                          <button disabled={!input.username.trim() || adminBusy === `member-add-${team.id}`} onClick={() => runAdminAction(`member-add-${team.id}`, () => teamsApi.adminAddTeamMember(team.id, { username: input.username.trim(), role: input.role }))}
                            className="px-4 py-2 bg-primary text-white rounded-lg disabled:opacity-50 flex items-center justify-center gap-2 text-sm">
                            <Plus className="w-4 h-4" />添加成员
                          </button>
                        </div>

                        <div className="overflow-x-auto">
                          <table className="w-full text-sm">
                            <thead>
                              <tr className="border-b border-dark-border text-left text-gray-400">
                                <th className="py-3">用户</th>
                                <th className="py-3">角色</th>
                                <th className="py-3">状态</th>
                                <th className="py-3 text-right">操作</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-dark-border">
                              {team.members.map(member => (
                                <tr key={member.id}>
                                  <td className="py-3">
                                    <p className="text-white font-medium">{member.username}</p>
                                    <p className="text-xs text-gray-500">ID {member.user_id} · {member.email || '无邮箱'}</p>
                                  </td>
                                  <td className="py-3">
                                    <select value={member.role} onChange={(event) => runAdminAction(`member-role-${member.id}`, () => teamsApi.adminUpdateTeamMember(team.id, member.id, { role: event.target.value }))}
                                      className="px-3 py-1.5 bg-dark-bg border border-dark-border rounded text-white">
                                      {ROLE_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
                                    </select>
                                  </td>
                                  <td className="py-3 text-gray-400">{member.is_active ? '启用' : '禁用'}{member.is_staff ? ' · 超级管理员' : ''}</td>
                                  <td className="py-3 text-right">
                                    <div className="flex flex-wrap justify-end gap-2">
                                      <select defaultValue="" onChange={(event) => {
                                        const targetTeamId = Number(event.target.value);
                                        if (targetTeamId && targetTeamId !== team.id) {
                                          runAdminAction(`member-transfer-${member.id}`, () =>
                                            teamsApi.adminSetUserTeam(member.user_id, { team_id: targetTeamId, role: member.role || 'developer' })
                                          );
                                        }
                                        event.currentTarget.value = '';
                                      }} className="px-3 py-1.5 bg-dark-bg border border-dark-border rounded text-gray-300">
                                        <option value="">转移团队</option>
                                        {(adminData?.teams || []).filter(targetTeam => targetTeam.id !== team.id).map(targetTeam => (
                                          <option key={targetTeam.id} value={targetTeam.id}>{targetTeam.name}</option>
                                        ))}
                                      </select>
                                      <button onClick={() => editAdminUser(member)} className="px-3 py-1.5 bg-dark-bg border border-dark-border text-gray-300 rounded hover:text-white">编辑</button>
                                      <button disabled={isCurrentAdminUser(member)} onClick={() => toggleAdminUserActive(member)} className="px-3 py-1.5 bg-dark-bg border border-dark-border text-gray-300 rounded hover:text-white disabled:opacity-40 disabled:cursor-not-allowed">
                                        {member.is_active ? '禁用' : '启用'}
                                      </button>
                                      <button onClick={() => resetAdminUserPassword(member)} className="px-3 py-1.5 bg-yellow-500/10 text-yellow-300 rounded inline-flex items-center gap-1">
                                        <KeyRound className="w-3.5 h-3.5" />重置密码
                                      </button>
                                      <button onClick={() => {
                                        if (confirm(`确定将 ${member.username} 移出 ${team.name} 吗？`)) {
                                          runAdminAction(`member-remove-${member.id}`, () => teamsApi.adminRemoveTeamMember(team.id, member.id));
                                        }
                                      }} className="px-3 py-1.5 text-red-400 bg-red-500/10 rounded hover:bg-red-500/20 inline-flex items-center gap-1">
                                        <UserMinus className="w-3.5 h-3.5" />移出
                                      </button>
                                      <button disabled={isCurrentAdminUser(member)} onClick={() => deleteAdminUser(member)} className="px-3 py-1.5 bg-red-500/10 text-red-400 rounded hover:bg-red-500/20 disabled:opacity-40 disabled:cursor-not-allowed">
                                        删除用户
                                      </button>
                                    </div>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </section>

            <section className="bg-dark-card border border-dark-border rounded-lg p-6 space-y-4">
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Users className="w-5 h-5 text-primary" />
                  <h2 className="text-xl font-semibold text-white">无团队用户</h2>
                </div>
                <div className="relative w-full md:w-80">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
                  <input value={userSearch} onChange={(event) => setUserSearch(event.target.value)}
                    placeholder="搜索用户名或邮箱" className="w-full pl-10 pr-3 py-2 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary" />
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-dark-border text-left text-gray-400">
                      <th className="py-3">用户</th>
                      <th className="py-3">状态</th>
                      <th className="py-3">分配团队</th>
                      <th className="py-3 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-border">
                    {filteredUsers.map((item: any) => (
                      <tr key={item.id}>
                        <td className="py-3">
                          <p className="text-white font-medium">{item.username}</p>
                          <p className="text-xs text-gray-500">ID {item.id} · {item.email || '无邮箱'}</p>
                        </td>
                        <td className="py-3 text-gray-400">{item.is_active ? '启用' : '禁用'}{item.is_staff ? ' · 超级管理员' : ''}</td>
                        <td className="py-3">
                          <div className="flex items-center gap-2">
                            <select defaultValue="" onChange={(event) => {
                              const teamId = Number(event.target.value);
                              if (teamId) {
                                runAdminAction(`user-team-${item.id}`, () => teamsApi.adminSetUserTeam(item.id, { team_id: teamId, role: 'developer' }));
                              }
                            }} className="px-3 py-1.5 bg-dark-bg border border-dark-border rounded text-white">
                              <option value="">选择团队</option>
                              {(adminData?.teams || []).map(team => <option key={team.id} value={team.id}>{team.name}</option>)}
                            </select>
                          </div>
                        </td>
                        <td className="py-3 text-right">
                          <div className="flex flex-wrap justify-end gap-2">
                            <button onClick={() => editAdminUser(item)} className="px-3 py-1.5 bg-dark-bg border border-dark-border text-gray-300 rounded hover:text-white">编辑</button>
                            <button disabled={isCurrentAdminUser(item)} onClick={() => toggleAdminUserActive(item)}
                              className="px-3 py-1.5 bg-dark-bg border border-dark-border text-gray-300 rounded hover:text-white disabled:opacity-40 disabled:cursor-not-allowed">{item.is_active ? '禁用' : '启用'}</button>
                            <button onClick={() => resetAdminUserPassword(item)} className="px-3 py-1.5 bg-yellow-500/10 text-yellow-300 rounded inline-flex items-center gap-1">
                              <KeyRound className="w-3.5 h-3.5" />重置密码
                            </button>
                            <button disabled={isCurrentAdminUser(item)} onClick={() => deleteAdminUser(item)} className="px-3 py-1.5 bg-red-500/10 text-red-400 rounded disabled:opacity-40 disabled:cursor-not-allowed">删除用户</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {filteredUsers.length === 0 && (
                      <tr><td colSpan={4} className="py-8 text-center text-gray-500">暂无匹配用户</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </main>
        </div>
      </div>
    );
  }

  if (!hasTeam) {
    return (
      <div className="min-h-screen bg-dark-bg">
        <Sidebar />
        <div className="ml-64">
          <Header />
          <main className="p-6 space-y-6">
            <div><h1 className="text-3xl font-bold text-white">团队管理</h1><p className="text-sm text-gray-400 mt-1">您尚未加入任何团队</p></div>
            {actionMsg && <div className="bg-primary/10 border border-primary/30 text-primary px-4 py-3 rounded-lg text-sm">{actionMsg}</div>}

            {hasPendingInvite && (
              <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-6">
                <p className="text-sm text-green-400 mb-3"><strong>{pendingInviteInfo.team_name}</strong> 邀请您加入团队</p>
                <div className="flex gap-3">
                  <button onClick={handleAcceptInvite} className="px-4 py-2 bg-green-500/10 border border-green-500/30 text-green-400 rounded-lg hover:bg-green-500/20 text-sm">接受邀请</button>
                  <button onClick={handleDeclineInvite} className="px-4 py-2 bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg hover:bg-red-500/20 text-sm">拒绝</button>
                </div>
              </div>
            )}

            <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4 flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-blue-400 mt-0.5 flex-shrink-0" />
              <p className="text-sm text-blue-200">每位用户只能属于一个团队。加入或创建新团队前，需要先退出当前团队。</p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-dark-card border border-dark-border rounded-lg p-6">
                <div className="flex items-center gap-2 mb-4"><Building className="w-5 h-5 text-primary" /><h3 className="text-lg font-semibold text-white">创建团队</h3></div>
                <div className="flex gap-3">
                  <input type="text" value={teamName} onChange={(event) => setTeamName(event.target.value)} placeholder="输入团队名称" onKeyDown={(event) => event.key === 'Enter' && handleCreateTeam()}
                    className="flex-1 px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary" />
                  <button onClick={handleCreateTeam} disabled={!teamName.trim()} className="px-6 py-3 bg-primary text-white font-medium rounded-lg disabled:opacity-50">创建</button>
                </div>
              </div>
              <div className="bg-dark-card border border-dark-border rounded-lg p-6">
                <div className="flex items-center gap-2 mb-4"><Search className="w-5 h-5 text-primary" /><h3 className="text-lg font-semibold text-white">加入团队</h3></div>
                <div className="flex gap-3">
                  <input type="text" value={joinTeamId} onChange={(event) => setJoinTeamId(event.target.value)} placeholder="输入团队 ID" onKeyDown={(event) => event.key === 'Enter' && handleJoinTeam()}
                    className="flex-1 px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary" />
                  <button onClick={handleJoinTeam} disabled={!joinTeamId} className="px-6 py-3 bg-primary text-white font-medium rounded-lg disabled:opacity-50">加入</button>
                </div>
              </div>
            </div>
          </main>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-dark-bg">
      <Sidebar />
      <div className="ml-64">
        <Header />
        <main className="p-6 space-y-6">
          <div className="flex items-center justify-between gap-4">
            <div><h1 className="text-3xl font-bold text-white">团队管理</h1><p className="text-sm text-gray-400 mt-1">{user.team_name} · ID <span className="text-primary font-mono">{user.team_id}</span> · 您的角色: {user.role}</p></div>
          </div>

          <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-blue-400 mt-0.5 flex-shrink-0" />
            <p className="text-sm text-blue-200">您当前属于团队 <strong className="text-blue-300">{user.team_name}</strong>。如需加入其他团队，请先退出当前团队。</p>
          </div>

          {hasPendingInvite && (
            <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-6">
              <p className="text-sm text-green-400 mb-3"><strong>{pendingInviteInfo.team_name}</strong> 邀请您加入团队</p>
              <div className="flex gap-3">
                <button onClick={handleAcceptInvite} className="px-4 py-2 bg-green-500/10 border border-green-500/30 text-green-400 rounded-lg hover:bg-green-500/20 text-sm">接受</button>
                <button onClick={handleDeclineInvite} className="px-4 py-2 bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg hover:bg-red-500/20 text-sm">拒绝</button>
              </div>
            </div>
          )}
          {actionMsg && <div className="bg-primary/10 border border-primary/30 text-primary px-4 py-3 rounded-lg text-sm">{actionMsg}</div>}

          <div className="flex space-x-1 bg-dark-card border border-dark-border rounded-lg p-1 w-fit flex-wrap">
            {[{ key: 'members', label: `成员 (${members.length})`, icon: Users },
              ...(isAdmin ? [{ key: 'pending', label: `待审核 (${pending.length})`, icon: AlertCircle }] : []),
              ...(isAdmin ? [{ key: 'invite', label: '邀请成员', icon: UserPlus }] : []),
            ].map(item => (
              <button key={item.key} onClick={() => setTab(item.key as any)} className={`px-4 py-2 rounded text-sm font-medium flex items-center gap-2 ${tab === item.key ? 'bg-primary text-white' : 'text-gray-400 hover:text-white'}`}><item.icon className="w-4 h-4" /><span>{item.label}</span></button>
            ))}
          </div>

          <div className="flex items-center justify-between mt-6">
            <div className="text-sm text-gray-500">
              {isAdmin && members.length <= 1 && <span className="text-yellow-500">您是唯一成员，可以安全解散团队</span>}
              {!isAdmin && <span>退出后仍可查看个人数据</span>}
            </div>
            {isAdmin ? (
              <button onClick={handleDissolve} disabled={actionLoading} className="px-5 py-2.5 bg-red-600/20 border border-red-500/30 text-red-400 rounded-lg hover:bg-red-600/30 text-sm flex items-center gap-2">
                <Trash2 className="w-4 h-4" /><span>解散团队</span>
              </button>
            ) : (
              <button onClick={handleLeave} disabled={actionLoading} className="px-5 py-2.5 bg-orange-600/20 border border-orange-500/30 text-orange-400 rounded-lg hover:bg-orange-600/30 text-sm flex items-center gap-2">
                <LogOut className="w-4 h-4" /><span>退出团队</span>
              </button>
            )}
          </div>

          {tab === 'members' && (
            <div className="bg-dark-card border border-dark-border rounded-lg overflow-hidden">
              <table className="w-full">
                <thead><tr className="border-b border-dark-border"><th className="text-left px-6 py-4 text-xs font-medium text-gray-400 uppercase">用户</th><th className="text-left px-6 py-4 text-xs font-medium text-gray-400 uppercase">角色</th><th className="text-left px-6 py-4 text-xs font-medium text-gray-400 uppercase">加入</th><th className="text-right px-6 py-4 text-xs font-medium text-gray-400 uppercase">操作</th></tr></thead>
                <tbody className="divide-y divide-dark-border">
                  {members.map(member => (
                    <tr key={member.id} className="hover:bg-dark-hover">
                      <td className="px-6 py-4"><p className="text-sm font-medium text-white">{member.username}</p><p className="text-xs text-gray-500">{member.email}</p></td>
                      <td className="px-6 py-4">
                        {isAdmin && member.user_id !== user.id && member.role !== 'admin' ? (
                          <select value={member.role} onChange={(event) => handleChangeRole(member.id, event.target.value)} className="px-3 py-1.5 bg-dark-bg border border-dark-border rounded text-sm text-white">
                            {MEMBER_ROLE_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
                          </select>
                        ) : <span className="text-sm text-gray-300">{member.role_label}</span>}
                      </td>
                      <td className="px-6 py-4"><span className="text-sm text-gray-400">{member.joined_at?.substring(0, 10) || '-'}</span></td>
                      <td className="px-6 py-4 text-right">
                        {isAdmin && member.user_id !== user.id && member.role !== 'admin' && (
                          <button onClick={() => handleKick(member.id)} className="px-3 py-1.5 bg-red-500/10 text-red-400 rounded text-sm hover:bg-red-500/20 inline-flex items-center gap-1"><Trash2 className="w-3.5 h-3.5" /><span>移出</span></button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'pending' && (
            <div className="bg-dark-card border border-dark-border rounded-lg overflow-hidden">
              <table className="w-full">
                <thead><tr className="border-b border-dark-border"><th className="text-left px-6 py-4 text-xs font-medium text-gray-400 uppercase">用户</th><th className="text-left px-6 py-4 text-xs font-medium text-gray-400 uppercase">申请时间</th><th className="text-right px-6 py-4 text-xs font-medium text-gray-400 uppercase">操作</th></tr></thead>
                <tbody className="divide-y divide-dark-border">
                  {pending.length === 0 ? <tr><td colSpan={3} className="px-6 py-8 text-center text-gray-500">暂无待审核成员</td></tr>
                  : pending.map(member => (
                    <tr key={member.id} className="hover:bg-dark-hover">
                      <td className="px-6 py-4"><p className="text-sm font-medium text-white">{member.username}</p><p className="text-xs text-gray-500">{member.email}</p></td>
                      <td className="px-6 py-4"><span className="text-sm text-gray-400">{member.joined_at?.substring(0, 10)}</span></td>
                      <td className="px-6 py-4 text-right"><div className="flex items-center justify-end gap-2">
                        <button onClick={() => handleApprove(member.id)} className="px-4 py-1.5 bg-green-500/10 text-green-400 rounded-lg text-sm hover:bg-green-500/20"><Check className="w-3.5 h-3.5 inline mr-1" />通过</button>
                        <button onClick={() => handleReject(member.id)} className="px-4 py-1.5 bg-red-500/10 text-red-400 rounded-lg text-sm hover:bg-red-500/20"><X className="w-3.5 h-3.5 inline mr-1" />拒绝</button>
                      </div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'invite' && (
            <div className="bg-dark-card border border-dark-border rounded-lg p-6 max-w-lg">
              <h3 className="text-lg font-semibold text-white mb-4">邀请新成员</h3>
              <div className="flex items-center gap-3">
                <div className="flex-1 relative">
                  <Mail className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
                  <input type="text" placeholder="输入要邀请的用户名" value={inviteName} onChange={(event) => setInviteName(event.target.value)} onKeyDown={(event) => event.key === 'Enter' && handleInvite()}
                    className="w-full pl-10 pr-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-primary" />
                </div>
                <button onClick={handleInvite} disabled={inviting || !inviteName.trim()} className="px-6 py-3 bg-primary text-white font-medium rounded-lg disabled:opacity-50 flex items-center gap-2">
                  {inviting ? <Loader2 className="w-4 h-4 animate-spin" /> : <UserPlus className="w-4 h-4" />}<span>邀请</span>
                </button>
              </div>
              <p className="text-xs text-gray-500 mt-3">邀请后需对方接受才能加入团队</p>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
