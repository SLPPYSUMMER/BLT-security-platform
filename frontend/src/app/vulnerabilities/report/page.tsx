'use client';

import { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import Sidebar from '@/components/Sidebar';
import Header from '@/components/Header';
import { reportApi, teamsApi } from '@/services/api';
import { useAuth } from '@/contexts/AuthContext';
import { Send, Loader2, User, Paperclip, Upload, X, FileText } from 'lucide-react';

export default function ReportVulnerabilityPage() {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [duplicateWarn, setDuplicateWarn] = useState('');
  const [members, setMembers] = useState<any[]>([]);
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [fileStatuses, setFileStatuses] = useState<Record<string, 'pending' | 'uploading' | 'uploaded' | 'failed'>>({});

  const allowedAttachmentExtensions = new Set([
    'jpg', 'jpeg', 'png', 'gif', 'pdf',
    'zip', 'tar', 'gz', 'doc', 'docx',
    'txt', 'py', 'js', 'sh',
  ]);
  const maxAttachmentSize = 50 * 1024 * 1024;
  
  const { user } = useAuth();
  const isStaff = user?.is_staff;
  const canAssignAnyone = isStaff || user?.role === '管理员' || user?.role === '项目经理';
  const hasTeam = !!(user?.team_id);
  
  // 如果用户没有团队，默认为个人漏洞并自动设置处理人
  const defaultPersonal = !hasTeam;
  const defaultAssigneeId = !hasTeam && user ? user.id : 0;

  const [formData, setFormData] = useState({
    title: '',
    severity: 'high',
    description: '',
    affected_url: '',
    reproduction_steps: '',
    impact_scope: '',
    cve_id: '',
    project_id: 1,
    assignee_id: defaultAssigneeId,
    personal: defaultPersonal,
  });

  const assignableMembers = (() => {
    if (canAssignAnyone) {
      if (members.length === 0 && user && !hasTeam) {
        return [{ user_id: user.id, username: user.name, role_label: '自己' }];
      }
      return members;
    }
    const filtered = members.filter((m: any) => m.user_id === user?.id);
    if (filtered.length === 0 && user && !hasTeam) {
      return [{ user_id: user.id, username: user.name, role_label: '自己' }];
    }
    return filtered;
  })();

  useEffect(() => {
    teamsApi.members().then(m => setMembers(m.items || [])).catch(() => {});
  }, []);

  // 个人漏洞时自动设置为当前用户为处理人
  useEffect(() => {
    if (formData.personal && user) {
      update('assignee_id', user.id);
    }
  }, [formData.personal, user]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setDuplicateWarn('');
    if (!formData.title.trim()) { setError('请输入漏洞标题'); return; }
    if (!formData.description.trim()) { setError('请输入漏洞描述'); return; }
    if (formData.description.trim().length < 10) { setError('漏洞描述至少需要10个字符'); return; }
    if (!formData.impact_scope.trim()) { setError('影响范围为必填项'); return; }

    setLoading(true);
    try {
      const payload = { ...formData };
      if (!payload.assignee_id) delete (payload as any).assignee_id;
      if (selectedFiles.length > 0) {
        setFileStatuses(Object.fromEntries(selectedFiles.map(file => [fileKey(file), 'uploading'])));
      }
      const result = selectedFiles.length > 0
        ? await reportApi.createWithAttachments(payload, selectedFiles)
        : await reportApi.create(payload);
      const vulnId = result.vuln_id || result.vuln_id;
      if (selectedFiles.length > 0) {
        setFileStatuses(Object.fromEntries(selectedFiles.map(file => [fileKey(file), 'uploaded'])));
      }
      router.push(vulnId ? `/vulnerabilities/${vulnId}` : '/vulnerabilities');
    } catch (err: any) {
      if (selectedFiles.length > 0) {
        setFileStatuses(Object.fromEntries(selectedFiles.map(file => [fileKey(file), 'failed'])));
      }
      setError(err.message || '提交失败');
    } finally {
      setLoading(false);
    }
  };

  const update = (key: string, value: any) => setFormData({ ...formData, [key]: value });

  const fileKey = (file: File) => `${file.name}-${file.size}-${file.lastModified}`;

  const handleAddFiles = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || []);
    if (files.length > 0) {
      const invalidFile = files.find(file => {
        const ext = file.name.includes('.') ? file.name.split('.').pop()?.toLowerCase() : '';
        return !ext || !allowedAttachmentExtensions.has(ext) || file.size > maxAttachmentSize;
      });
      if (invalidFile) {
        const ext = invalidFile.name.includes('.') ? invalidFile.name.split('.').pop()?.toLowerCase() : '';
        setError(
          !ext || !allowedAttachmentExtensions.has(ext)
            ? `不支持的附件类型：${invalidFile.name}`
            : `附件不能超过 50MB：${invalidFile.name}`
        );
        e.target.value = '';
        return;
      }
      setError('');
      setSelectedFiles(prev => [...prev, ...files]);
      setFileStatuses(prev => ({
        ...prev,
        ...Object.fromEntries(files.map(file => [fileKey(file), 'pending'] as const)),
      }));
      e.target.value = '';
    }
  };

  const removeFile = (index: number) => {
    setSelectedFiles(prev => {
      const file = prev[index];
      if (file) {
        setFileStatuses(statuses => {
          const next = { ...statuses };
          delete next[fileKey(file)];
          return next;
        });
      }
      return prev.filter((_, i) => i !== index);
    });
  };

  const formatSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  };

  const uploadStatusLabel = (file: File) => {
    const status = fileStatuses[fileKey(file)] || 'pending';
    if (status === 'uploading') return { text: '上传中', className: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30' };
    if (status === 'uploaded') return { text: '已上传', className: 'text-green-400 bg-green-500/10 border-green-500/30' };
    if (status === 'failed') return { text: '上传失败', className: 'text-red-400 bg-red-500/10 border-red-500/30' };
    return { text: '待随报告提交', className: 'text-gray-400 bg-gray-500/10 border-gray-500/30' };
  };

  return (
    <div className="min-h-screen bg-dark-bg">
      <Sidebar />
      <div className="ml-64">
        <Header />
        <main className="p-6 space-y-6">
          <div>
            <h1 className="text-3xl font-bold text-white">漏洞上报</h1>
            <p className="text-sm text-gray-400 mt-1">提交新的安全漏洞报告</p>
          </div>

          <form onSubmit={handleSubmit} className="max-w-4xl mx-auto bg-dark-card border border-dark-border rounded-xl p-8 space-y-6">
            {error && <div className="bg-red-500/10 border border-red-500/30 text-red-400 px-4 py-3 rounded-lg text-sm">{error}</div>}

            {hasTeam && (
              <fieldset className="space-y-3">
                <div className="flex items-center justify-between gap-4">
                  <legend className="text-sm font-medium text-gray-300">漏洞归属</legend>
                  <span className="text-xs text-gray-500">当前：{formData.personal ? '个人漏洞' : '团队漏洞'}</span>
                </div>
                <div className="flex flex-wrap gap-6 rounded-lg border border-dark-border bg-dark-bg px-4 py-3">
                  <label className="flex cursor-pointer items-start gap-3 text-gray-300">
                    <input
                      type="radio"
                      name="reportOwnership"
                      checked={formData.personal}
                      onChange={() => update('personal', true)}
                      className="mt-1 h-4 w-4 border-dark-border bg-dark-card text-primary focus:ring-2 focus:ring-primary focus:ring-offset-0"
                    />
                    <span>
                      <span className="block text-sm font-medium text-white">个人漏洞</span>
                      <span className="block text-xs text-gray-500">不关联团队，处理人自动设为自己</span>
                    </span>
                  </label>
                  <label className="flex cursor-pointer items-start gap-3 text-gray-300">
                    <input
                      type="radio"
                      name="reportOwnership"
                      checked={!formData.personal}
                      onChange={() => update('personal', false)}
                      className="mt-1 h-4 w-4 border-dark-border bg-dark-card text-primary focus:ring-2 focus:ring-primary focus:ring-offset-0"
                    />
                    <span>
                      <span className="block text-sm font-medium text-white">团队漏洞</span>
                      <span className="block text-xs text-gray-500">提交到当前团队，可指派团队成员</span>
                    </span>
                  </label>
                </div>
              </fieldset>
            )}

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">漏洞标题 *</label>
              <input type="text" placeholder="请输入漏洞标题" value={formData.title}
                onChange={(e) => update('title', e.target.value)}
                className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors" />
            </div>

            <div className="grid grid-cols-3 gap-6">
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">严重程度 *</label>
                <select value={formData.severity} onChange={(e) => update('severity', e.target.value)}
                  className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white focus:outline-none focus:border-primary cursor-pointer">
                  <option value="critical">极危</option>
                  <option value="high">高危</option>
                  <option value="medium">中危</option>
                  <option value="low">低危</option>
                </select>
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                  {formData.personal ? '处理人（自动指派）' : '指派处理人'}
                </label>
                {formData.personal ? (
                  <div className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-gray-400 flex items-center space-x-2">
                    <User className="w-4 h-4" />
                    <span>{user?.name || '自己'} （个人漏洞自动设为处理人）</span>
                  </div>
                ) : (
                  <>
                    <select value={formData.assignee_id || ''} onChange={(e) => update('assignee_id', parseInt(e.target.value) || 0)}
                      className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white focus:outline-none focus:border-primary cursor-pointer">
                      <option value="">不指派（待分派）</option>
                      {assignableMembers.map(m => (
                        <option key={m.user_id} value={m.user_id}>{m.username} ({m.role_label})</option>
                      ))}
                    </select>
                    {assignableMembers.length === 0 && <p className="text-xs text-gray-500 mt-1">暂无团队成员，不指派将进入待分派状态</p>}
                  </>
                )}
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">CVE 编号</label>
                <input type="text" placeholder="CVE-2024-XXXX" value={formData.cve_id}
                  onChange={(e) => update('cve_id', e.target.value)}
                  className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors" />
              </div>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">受影响 URL</label>
              <input type="url" placeholder="https://example.com/vulnerable-endpoint" value={formData.affected_url}
                onChange={(e) => update('affected_url', e.target.value)}
                className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors" />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">漏洞描述 *（至少10个字符）</label>
              <textarea rows={5} placeholder="请详细描述漏洞..." value={formData.description}
                onChange={(e) => update('description', e.target.value)}
                className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors resize-none" />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">影响范围 *</label>
              <textarea rows={3} placeholder="请描述漏洞的影响范围，如受影响系统、用户数量等..." value={formData.impact_scope}
                onChange={(e) => update('impact_scope', e.target.value)}
                className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors resize-none" />
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">复现步骤</label>
              <textarea rows={4} placeholder="请描述漏洞复现步骤..." value={formData.reproduction_steps}
                onChange={(e) => update('reproduction_steps', e.target.value)}
                className="w-full px-4 py-3 bg-dark-bg border border-dark-border rounded-lg text-white placeholder-gray-600 focus:outline-none focus:border-primary transition-colors resize-none" />
            </div>

            <div className="pt-6 border-t border-dark-border">
              <div className="flex items-center space-x-2 mb-3">
                <Paperclip className="w-5 h-5 text-primary" />
                <h3 className="text-sm font-semibold text-white">附件（可选）</h3>
                <span className="text-xs text-gray-600">
                  {selectedFiles.length > 0 ? `已选择 ${selectedFiles.length} 个文件` : 'POC代码、截图等'}
                </span>
              </div>

              <label className="block p-4 border-2 border-dashed border-dark-border hover:border-gray-500 hover:bg-dark-hover rounded-lg text-center cursor-pointer transition-all">
                <div className="flex items-center justify-center space-x-2 text-gray-400">
                  <Upload className="w-5 h-5" />
                  <span className="text-sm">选择文件</span>
                </div>
                <input type="file" className="hidden" onChange={handleAddFiles} multiple
                  accept=".jpg,.jpeg,.png,.gif,.pdf,.zip,.tar,.gz,.doc,.docx,.txt,.py,.js,.sh" />
              </label>
              <p className="text-xs text-gray-600 mt-2">支持 jpg/png/gif/pdf/zip/tar/gz/doc/docx/txt/py/js/sh，最大 50MB</p>

              {selectedFiles.length > 0 && (
                <div className="mt-3 space-y-2">
                  {selectedFiles.map((file, i) => (
                    <div key={i} className="flex items-center justify-between bg-dark-bg rounded-lg p-2.5 border border-dark-border">
                      <div className="flex items-center space-x-2 min-w-0">
                        <FileText className="w-4 h-4 text-green-400 flex-shrink-0" />
                        <span className="text-sm text-white truncate">{file.name}</span>
                        <span className="text-xs text-gray-500 flex-shrink-0">({formatSize(file.size)})</span>
                        <span className={`text-xs border rounded-full px-2 py-0.5 flex-shrink-0 ${uploadStatusLabel(file).className}`}>
                          {uploadStatusLabel(file).text}
                        </span>
                      </div>
                      <button type="button" onClick={() => removeFile(i)} disabled={loading}
                        className="p-1 text-gray-500 hover:text-red-400 flex-shrink-0 disabled:opacity-40">
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="flex items-center justify-between pt-6 border-t border-dark-border">
              <button type="button" onClick={() => router.push('/vulnerabilities')}
                className="px-6 py-3 bg-dark-bg border border-dark-border rounded-lg text-gray-300 hover:bg-dark-hover hover:border-gray-600 transition-all">取消</button>
              <button type="submit" disabled={loading}
                className="px-8 py-3 bg-gradient-to-r from-primary to-cyan-400 text-white font-semibold rounded-lg hover:shadow-lg hover:shadow-primary/25 transition-all flex items-center space-x-2 disabled:opacity-50">
                {loading ? <Loader2 className="w-5 h-5 animate-spin" /> : <Send className="w-5 h-5" />}
                <span>提交漏洞报告</span>
              </button>
            </div>
          </form>
        </main>
      </div>
    </div>
  );
}
