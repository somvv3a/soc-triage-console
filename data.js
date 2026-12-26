/* Sample environment: 15 alerts from a fictional Riyadh-based company,
   plus the local threat-intel and asset tables the engine enriches against.
   Timestamps are generated relative to page load so the demo always looks
   like a live shift. */

export const ASSETS = {
  'DC-01':            { role: 'Domain controller',            roleAr: 'متحكم النطاق',              criticality: 'critical' },
  'FILE-SRV-02':      { role: 'File server (finance shares)', roleAr: 'سيرفر ملفات (مجلدات المالية)', criticality: 'critical' },
  'PORTAL-PROD-01':   { role: 'Public web portal',            roleAr: 'البوابة العامة',            criticality: 'critical' },
  'VPN-GW-01':        { role: 'VPN gateway',                  roleAr: 'بوابة VPN',                 criticality: 'high' },
  'MAIL-GW-01':       { role: 'Mail gateway',                 roleAr: 'بوابة البريد',              criticality: 'high' },
  'AWS-PROD':         { role: 'Production AWS account',       roleAr: 'حساب الإنتاج السحابي',      criticality: 'critical' },
  'FIN-WS-014':       { role: 'Finance workstation',          roleAr: 'جهاز المالية',              criticality: 'high' },
  'IT-WS-002':        { role: 'IT admin workstation',         roleAr: 'جهاز مسؤول IT',             criticality: 'high' },
  'HR-WS-008':        { role: 'HR workstation',               roleAr: 'جهاز الموارد البشرية',      criticality: 'medium' },
  'APP-WS-031':       { role: 'Application team workstation', roleAr: 'جهاز فريق التطبيقات',       criticality: 'medium' },
  'ENG-WS-017':       { role: 'Engineering workstation',      roleAr: 'جهاز الهندسة',              criticality: 'medium' },
  'OPS-WS-006':       { role: 'Operations workstation',       roleAr: 'جهاز العمليات',             criticality: 'medium' },
};

export const USERS = {
  'svc_backup':    { privileged: true,  dept: 'IT',        type: 'service' },
  'svc_sql':       { privileged: true,  dept: 'IT',        type: 'service' },
  'root@prod':     { privileged: true,  dept: 'Cloud',     type: 'cloud-root' },
  'admin.it':      { privileged: true,  dept: 'IT',        type: 'admin' },
  'm.alqahtani':   { privileged: false, dept: 'Finance' },
  'a.ghamdi':      { privileged: false, dept: 'Finance' },
  's.alharbi':     { privileged: false, dept: 'Sales' },
  'r.otaibi':      { privileged: false, dept: 'Operations' },
  'n.alzahrani':   { privileged: false, dept: 'HR' },
  'k.almutairi':   { privileged: false, dept: 'Engineering' },
};

export const INTEL = {
  ips: {
    '185.220.101.47': { rep: 'malicious',  label: 'Tor exit node listed on 3 intel feeds' },
    '45.155.205.233': { rep: 'malicious',  label: 'RDP brute-force source, 41 reports in 30 days' },
    '193.32.162.91':  { rep: 'malicious',  label: 'Phishing kit host, tied to 6 campaigns' },
    '91.240.118.168': { rep: 'malicious',  label: 'Known C2 panel, active this week' },
    '10.20.4.55':     { rep: 'clean',      label: 'Internal vulnerability scanner (authorized)', allowlist: true },
    '10.10.8.21':     { rep: 'clean',      label: 'Corporate jump host', allowlist: true },
  },
  domains: {
    'microsoft-login-secure.com': { rep: 'malicious',  label: 'Lookalike of login.microsoftonline.com, registered 6 days ago' },
    'vendor-invoices-portal.com': { rep: 'suspicious', label: 'Registered 11 days ago, no prior mail history' },
    'cdn-update-service.xyz':     { rep: 'malicious',  label: 'Known DNS tunnelling infrastructure' },
    'dropbox-share-files.net':    { rep: 'suspicious', label: 'Personal file-sharing proxy, not the corporate tenant' },
  },
  hashes: {
    '9f2a4c1e77b0d3a5e6c8f10b2d4a6e8c1f3a5b7d9e0c2a4b6d8f0e2c4a6b8d0f': { rep: 'malicious', label: 'Mimikatz variant (LSASS access), 12 sandbox detections' },
    '3c7e9b1d5f2a4c6e8b0d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e': { rep: 'suspicious', label: 'Unsigned loader seen in 3 recent intrusions' },
  },
  signers: {
    'Contoso IT Tools Ltd': { approved: true, label: 'Approved corporate IT tooling' },
  },
};

/* minutesAgo keeps the dataset fresh; the factory below turns it into ISO. */
const RAW = [
  {
    id: 'ALT-1042', minutesAgo: 11, source: 'EDR', kind: 'ransomware', severityHint: 'critical',
    title: 'Mass file rename with ransom-note pattern',
    titleAr: 'إعادة تسمية جماعية للملفات بنمط طلب فدية',
    desc: 'File server began renaming documents to *.locked and dropping a note file in every share within 90 seconds.',
    descAr: 'بدأ سيرفر الملفات بإعادة تسمية المستندات إلى *.locked وإسقاط ملف ملاحظة في كل مجلد خلال ٩٠ ثانية.',
    host: 'FILE-SRV-02', user: 'svc_backup', process: 'vssadmin.exe → encryptor.tmp', count: 4820,
    technique: { id: 'T1486', tactic: 'impact', name: 'Data Encrypted for Impact' },
  },
  {
    id: 'ALT-1041', minutesAgo: 23, source: 'EDR', kind: 'credential-dumping', severityHint: 'high',
    title: 'LSASS access by unsigned binary',
    titleAr: 'وصول إلى LSASS عبر ملف غير موقّع',
    desc: 'Unsigned executable read LSASS memory on a finance workstation; hash matches a known Mimikatz variant.',
    descAr: 'ملف تنفيذي غير موقّع قرأ ذاكرة LSASS على جهاز المالية، والبصمة مطابقة لنسخة Mimikatz معروفة.',
    host: 'FIN-WS-014', user: 'm.alqahtani', process: 'm.exe (C:\\Users\\Public\\m.exe)',
    hash: '9f2a4c1e77b0d3a5e6c8f10b2d4a6e8c1f3a5b7d9e0c2a4b6d8f0e2c4a6b8d0f',
    count: 1, technique: { id: 'T1003.001', tactic: 'credential-access', name: 'LSASS Memory' },
  },
  {
    id: 'ALT-1040', minutesAgo: 38, source: 'Mail gateway', kind: 'phishing', severityHint: 'medium',
    title: 'Credential-harvesting link delivered to 4 mailboxes',
    titleAr: 'رابط سرقة بيانات اعتماد وصل إلى ٤ صناديق بريد',
    desc: 'Message spoofing the Microsoft sign-in page; the domain is a 6-day-old lookalike. SPF and DMARC both failed.',
    descAr: 'رسالة تنتحل صفحة دخول Microsoft، والنطاق مشابه عمره ٦ أيام. فشل SPF و DMARC.',
    host: 'MAIL-GW-01', user: 'r.otaibi', domain: 'microsoft-login-secure.com',
    srcIp: '193.32.162.91', count: 4, authFail: true,
    technique: { id: 'T1566.002', tactic: 'initial-access', name: 'Spearphishing Link' },
  },
  {
    id: 'ALT-1039', minutesAgo: 54, source: 'Firewall', kind: 'c2', severityHint: 'high',
    title: 'Outbound beacon to a Tor exit node',
    titleAr: 'اتصال دوري صادر إلى عقدة خروج Tor',
    desc: 'Workstation opened 41 short TLS sessions to a Tor exit over 70 minutes, roughly every 100 seconds.',
    descAr: 'جهاز فتح ٤١ جلسة TLS قصيرة إلى عقدة Tor خلال ٧٠ دقيقة، بمعدل كل ١٠٠ ثانية تقريباً.',
    host: 'APP-WS-031', user: 'k.almutairi', dstIp: '185.220.101.47', count: 41, beaconSeconds: 100,
    technique: { id: 'T1071.001', tactic: 'command-and-control', name: 'Web Protocols' },
  },
  {
    id: 'ALT-1038', minutesAgo: 68, source: 'SIEM', kind: 'bruteforce', severityHint: 'high',
    title: 'VPN login: 240 failures then a success',
    titleAr: 'دخول VPN: ٢٤٠ محاولة فاشلة ثم نجاح',
    desc: 'Password spraying against the VPN portal from a single source, followed by a successful sign-in for the same account.',
    descAr: 'رشّ كلمات مرور على بوابة VPN من مصدر واحد، تلاه دخول ناجح لنفس الحساب.',
    host: 'VPN-GW-01', user: 's.alharbi', srcIp: '45.155.205.233', count: 241, failThenSuccess: true,
    technique: { id: 'T1110.003', tactic: 'credential-access', name: 'Password Spraying' },
  },
  {
    id: 'ALT-1037', minutesAgo: 96, source: 'Cloud (AWS)', kind: 'cloud-root', severityHint: 'high',
    title: 'Root account console login without MFA',
    titleAr: 'دخول حساب الجذر إلى لوحة السحابة بدون MFA',
    desc: 'The production AWS root account signed in from a new country and MFA was not used.',
    descAr: 'حساب الجذر في بيئة الإنتاج سجّل الدخول من دولة جديدة وبدون MFA.',
    host: 'AWS-PROD', user: 'root@prod', srcIp: '91.240.118.168', count: 1, noMfa: true,
    technique: { id: 'T1078.004', tactic: 'initial-access', name: 'Cloud Accounts' },
  },
  {
    id: 'ALT-1036', minutesAgo: 132, source: 'EDR', kind: 'powershell', severityHint: 'medium',
    title: 'Encoded PowerShell spawned by Word',
    titleAr: 'PowerShell مشفّر ينطلق من Word',
    desc: 'winword.exe started PowerShell with a base64 encoded command that downloads a second stage.',
    descAr: 'winword.exe شغّل PowerShell بأمر مشفّر base64 يقوم بتنزيل مرحلة ثانية.',
    host: 'HR-WS-008', user: 'n.alzahrani', process: 'winword.exe → powershell.exe -enc SQBFAFgA…', count: 1,
    technique: { id: 'T1059.001', tactic: 'execution', name: 'PowerShell' },
  },
  {
    id: 'ALT-1035', minutesAgo: 168, source: 'IDS', kind: 'port-scan', severityHint: 'low',
    title: 'Port sweep across the server VLAN',
    titleAr: 'مسح منافذ على شبكة السيرفرات',
    desc: 'Sequential TCP connect attempts against 240 hosts in the server subnet from an internal address.',
    descAr: 'محاولات اتصال TCP متتابعة على ٢٤٠ جهازاً في شبكة السيرفرات من عنوان داخلي.',
    host: 'DC-01', user: 'admin.it', srcIp: '10.20.4.55', count: 2400,
    technique: { id: 'T1046', tactic: 'discovery', name: 'Network Service Discovery' },
  },
  {
    id: 'ALT-1034', minutesAgo: 210, source: 'DLP', kind: 'exfil', severityHint: 'high',
    title: '1.2 GB of HR documents uploaded to a personal drive',
    titleAr: 'رفع ١.٢ جيجابايت من ملفات الموارد البشرية إلى تخزين شخصي',
    desc: 'Bulk upload of payroll and contract files to a personal file-sharing account outside the corporate tenant.',
    descAr: 'رفع مجمّع لملفات الرواتب والعقود إلى حساب مشاركة شخصي خارج حساب الشركة.',
    host: 'OPS-WS-006', user: 'n.alzahrani', domain: 'dropbox-share-files.net', count: 812,
    technique: { id: 'T1567.002', tactic: 'exfiltration', name: 'Exfiltration to Cloud Storage' },
  },
  {
    id: 'ALT-1033', minutesAgo: 264, source: 'Mail gateway', kind: 'bec', severityHint: 'high',
    title: 'Vendor bank-details change request',
    titleAr: 'طلب تغيير بيانات بنكية من مورّد',
    desc: 'Message claiming to be a known vendor asks finance to send the next payment to a new account. Reply-to differs from the from address.',
    descAr: 'رسالة تدّعي أنها من مورّد معروف تطلب من المالية تحويل الدفعة القادمة إلى حساب جديد، وعنوان الرد يختلف عن المرسل.',
    host: 'MAIL-GW-01', user: 'a.ghamdi', domain: 'vendor-invoices-portal.com', count: 3, authFail: true,
    technique: { id: 'T1656', tactic: 'initial-access', name: 'Impersonation' },
  },
  {
    id: 'ALT-1032', minutesAgo: 340, source: 'WAF', kind: 'sqli', severityHint: 'medium',
    title: 'SQL injection attempts against the public portal',
    titleAr: 'محاولات حقن SQL على البوابة العامة',
    desc: 'Union-based payloads against the search parameter, 87 requests in 6 minutes from one address.',
    descAr: 'حمولات union-based على معامل البحث، ٨٧ طلباً في ٦ دقائق من عنوان واحد.',
    host: 'PORTAL-PROD-01', srcIp: '193.32.162.91', url: '/catalog?q=1%20UNION%20SELECT…', count: 87,
    technique: { id: 'T1190', tactic: 'initial-access', name: 'Exploit Public-Facing Application' },
  },
  {
    id: 'ALT-1031', minutesAgo: 420, source: 'EDR', kind: 'unsigned-binary', severityHint: 'medium',
    title: 'Unsigned binary executed from %TEMP%',
    titleAr: 'تشغيل ملف غير موقّع من مجلد %TEMP%',
    desc: 'Administrator ran a portable tool from a temp folder during a maintenance session.',
    descAr: 'مسؤول النظام شغّل أداة محمولة من مجلد مؤقت أثناء جلسة صيانة.',
    host: 'IT-WS-002', user: 'admin.it', process: '%TEMP%\\psstool.exe',
    hash: '3c7e9b1d5f2a4c6e8b0d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e',
    signer: 'Contoso IT Tools Ltd', count: 2,
    technique: { id: 'T1204.002', tactic: 'execution', name: 'Malicious File' },
  },
  {
    id: 'ALT-1030', minutesAgo: 68, source: 'SIEM', kind: 'service-account', severityHint: 'medium',
    title: 'Service account signed in at 03:12 from a workstation',
    titleAr: 'حساب خدمة سجّل الدخول ٠٣:١٢ من جهاز مستخدم',
    desc: 'The SQL service account authenticated interactively from a finance workstation, which it has never done before.',
    descAr: 'حساب خدمة SQL سجّل دخولاً تفاعلياً من جهاز مالية، وهذا لم يحدث من قبل.',
    host: 'FIN-WS-014', user: 'svc_sql', count: 1,
    technique: { id: 'T1078.002', tactic: 'defense-evasion', name: 'Domain Accounts' },
  },
  {
    id: 'ALT-1029', minutesAgo: 640, source: 'DNS', kind: 'dns-tunnel', severityHint: 'medium',
    title: 'High-volume TXT queries to one domain',
    titleAr: 'استعلامات TXT كثيفة لنطاق واحد',
    desc: '3,400 TXT lookups to a single domain in 20 minutes with long encoded subdomains.',
    descAr: '٣٤٠٠ استعلام TXT لنطاق واحد في ٢٠ دقيقة بنطاقات فرعية طويلة ومشفّرة.',
    host: 'ENG-WS-017', user: 'k.almutairi', domain: 'cdn-update-service.xyz', count: 3400,
    technique: { id: 'T1071.004', tactic: 'command-and-control', name: 'DNS' },
  },
  {
    id: 'ALT-1028', minutesAgo: 780, source: 'Firewall', kind: 'rdp-bruteforce', severityHint: 'high',
    title: 'RDP brute force from the internet',
    titleAr: 'محاولات تخمين RDP من الإنترنت',
    desc: '1,180 RDP attempts against one host from a known brute-force source; no success recorded.',
    descAr: '١١٨٠ محاولة RDP على جهاز واحد من مصدر تخمين معروف، بدون أي نجاح مسجّل.',
    host: 'DC-01', srcIp: '45.155.205.233', count: 1180,
    technique: { id: 'T1021.001', tactic: 'lateral-movement', name: 'Remote Desktop Protocol' },
  },
];

/* Pre-seeded analyst decisions, so the dashboard reflects a shift already
   in progress. Everything else is left for the visitor to triage. */
export const SEED_DECISIONS = {
  'ALT-1035': { status: 'closed', verdict: 'fp', note: 'Authorized vulnerability scanner, change CH-4471.' },
  'ALT-1031': { status: 'closed', verdict: 'fp', note: 'Signed IT tooling, confirmed with the admin.' },
  'ALT-1032': { status: 'escalated', verdict: 'tp', note: 'WAF blocked it, but the source is reused — L2 asked for the full request log.' },
  'ALT-1033': { status: 'review', verdict: 'suspicious', note: 'Waiting on the vendor to confirm the bank change by phone.' },
};

export function buildSampleAlerts(now = Date.now()){
  return RAW.map(a => {
    const { minutesAgo, ...rest } = a;
    return { ...rest, ts: new Date(now - minutesAgo * 60000).toISOString(), sample: true };
  });
}

export const SOURCES = ['EDR', 'SIEM', 'Firewall', 'IDS', 'WAF', 'DNS', 'DLP', 'Mail gateway', 'Cloud (AWS)'];
