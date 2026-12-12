import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type {NextFunction, Request, Response} from 'express';

dotenv.config();

type UserRole = 'seeker' | 'recruiter' | 'admin';
type AccountStatus = 'active' | 'suspended';
type JobType = 'Full-time' | 'Part-time' | 'Internship';
type WorkMode = 'On-site' | 'Hybrid' | 'Remote';
type ExperienceLevel = 'Entry' | 'Mid' | 'Senior';
type JobStatus = 'open' | 'closed';
type NoticePeriod = 'Immediate' | '15 Days' | '30 Days' | '60+ Days';
type ApplicationStatus =
  | 'Applied'
  | 'Under Review'
  | 'Shortlisted'
  | 'Interview'
  | 'Offered'
  | 'Rejected'
  | 'Withdrawn';

interface JobAlert {
  id: string;
  keyword: string;
  location: string;
  workMode: WorkMode | '';
  minSalary: number;
  createdAt: string;
}

interface UserNotification {
  id: string;
  title: string;
  message: string;
  jobId?: string;
  createdAt: string;
  read: boolean;
}

interface InterviewSchedule {
  date: string;
  mode: 'Video Call' | 'Phone' | 'In-Person';
  locationOrLink: string;
}

interface ApplicationMessage {
  id: string;
  senderId: string;
  senderName: string;
  senderRole: UserRole;
  body: string;
  createdAt: string;
}

interface StoredUser {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  role: UserRole;
  status: AccountStatus;
  company?: string;
  companyIndustry?: string;
  companySize?: string;
  companyAbout?: string;
  companyWebsite?: string;
  location?: string;
  phone?: string;
  education?: string;
  skills?: string;
  headline?: string;
  bio?: string;
  experienceYears?: number;
  expectedSalary?: number;
  noticePeriod?: NoticePeriod;
  openToWork?: boolean;
  portfolioUrl?: string;
  defaultResumeName?: string;
  defaultResumeStoredName?: string | null;
  savedJobIds?: string[];
  followedCompanies?: string[];
  jobAlerts?: JobAlert[];
  notifications?: UserNotification[];
  createdAt: string;
}

interface StoredJob {
  id: string;
  title: string;
  company: string;
  department?: string;
  location: string;
  skills: string;
  type: JobType;
  workMode: WorkMode;
  experienceLevel: ExperienceLevel;
  salary: number;
  openings: number;
  deadline: string;
  status: JobStatus;
  recruiterId: string;
  recruiter: string;
  email: string;
  description: string;
  benefits?: string;
  createdAt: string;
}

interface StoredApplication {
  id: string;
  jobId: string;
  jobTitle: string;
  company: string;
  recruiterId: string;
  recruiterEmail: string;
  applicantId: string;
  name: string;
  email: string;
  phone: string;
  education: string;
  candidateSkills: string;
  coverNote?: string;
  recruiterNote?: string;
  interview?: InterviewSchedule;
  messages?: ApplicationMessage[];
  resumeName: string;
  resumeStoredName: string | null;
  date: string;
  createdAt: string;
  status: ApplicationStatus;
}

interface ActivityLogItem {
  id: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  target: string;
  createdAt: string;
}

interface DatabaseSchema {
  version: number;
  users: StoredUser[];
  jobs: StoredJob[];
  applications: StoredApplication[];
  activityLogs: ActivityLogItem[];
}

interface AuthenticatedRequest extends Request {
  authUser?: StoredUser;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const RESUMES_DIR = path.resolve(DATA_DIR, 'resumes');
const DB_PATH = path.resolve(DATA_DIR, 'db.json');

fs.mkdirSync(RESUMES_DIR, {recursive: true});

const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, originalHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const original = Buffer.from(originalHash, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

function signToken(userId: string, role: UserRole): string {
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      role,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    }),
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token: string): {sub: string; role: UserRole} | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed.sub || !parsed.exp || Date.now() > parsed.exp) return null;
    return {sub: String(parsed.sub), role: parsed.role};
  } catch {
    return null;
  }
}

function makeId(prefix: string): string {
  return `${prefix}_${Date.now().toString(36)}${crypto.randomBytes(3).toString('hex')}`;
}

function cleanText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

function cleanSafeUrl(val: unknown): string {
  const s = cleanText(val, 240);
  if (!s) return '';
  try {
    const parsed = new URL(s);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 160;
}

function buildSamplePdfBuffer(candidateName: string, headline: string, skills: string): Buffer {
  const safe = (s: string) => s.replace(/[()\\]/g, '').slice(0, 80);
  const streamContent = [
    'BT',
    '/F1 18 Tf',
    '54 740 Td',
    `(${safe(candidateName)} - Curriculum Vitae) Tj`,
    '/F1 11 Tf',
    '0 -26 Td',
    `(${safe(headline)}) Tj`,
    '0 -22 Td',
    `(Core Skills: ${safe(skills)}) Tj`,
    '0 -22 Td',
    '(CareerConnect Verified PDF Resume Document) Tj',
    'ET',
  ].join('\n');

  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n',
    `4 0 obj << /Length ${Buffer.byteLength(streamContent, 'utf8')} >> stream\n${streamContent}\nendstream endobj\n`,
    '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n',
  ];

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj;
  }
  const xrefPos = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}

function writeSamplePdf(fileName: string, candidateName: string, headline: string, skills: string): string {
  const safeBase = path.basename(fileName);
  const fullPath = path.resolve(RESUMES_DIR, safeBase);
  if (!fullPath.startsWith(RESUMES_DIR + path.sep)) {
    throw new Error('Invalid resume path');
  }
  if (!fs.existsSync(fullPath)) {
    fs.writeFileSync(fullPath, buildSamplePdfBuffer(candidateName, headline, skills));
  }
  return safeBase;
}

function createInitialDb(): DatabaseSchema {
  const now = new Date().toISOString();
  const demoRecruiterId = 'u_recruiter_demo';
  const rohanId = 'u_recruiter_codenest';
  const meeraId = 'u_recruiter_pixelworks';
  const demoSeekerId = 'u_seeker_demo';
  const ananyaId = 'u_seeker_ananya';
  const vikramId = 'u_seeker_vikram';
  const demoAdminId = 'u_admin_demo';

  const adminEmail =
    process.env.ADMIN_EMAIL && isValidEmail(process.env.ADMIN_EMAIL)
      ? process.env.ADMIN_EMAIL.toLowerCase()
      : 'admin@careerconnect.demo';
  const adminPassword =
    process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.length >= 6
      ? process.env.ADMIN_PASSWORD
      : 'demo123';

  const sampleResume1 = writeSamplePdf(
    'app_seed_1.pdf',
    'Aarav Sharma',
    'BE Computer Science - Frontend & Python Developer',
    'HTML, CSS, JavaScript, React, TypeScript, Python',
  );
  const sampleProfileResume1 = writeSamplePdf(
    'profile_u_seeker_demo.pdf',
    'Aarav Sharma',
    'Full-stack Web Developer - Profile Master Resume',
    'HTML, CSS, JavaScript, React, TypeScript, Python',
  );
  const sampleResume2 = writeSamplePdf(
    'app_seed_2.pdf',
    'Ananya Rao',
    'MCA Graduate - Backend Python & SQL Engineer',
    'Python, SQL, Django, REST APIs, PostgreSQL',
  );
  const sampleResume3 = writeSamplePdf(
    'app_seed_3.pdf',
    'Vikram Desai',
    'BDes Interaction Design - Product & UI Designer',
    'UI Design, Figma, Design Systems, CSS',
  );

  return {
    version: 3,
    users: [
      {
        id: demoSeekerId,
        name: 'Aarav Sharma',
        email: 'seeker@careerconnect.demo',
        passwordHash: hashPassword('demo123'),
        role: 'seeker',
        status: 'active',
        location: 'Bengaluru, Karnataka',
        phone: '+91 98450 11223',
        education: 'BE Computer Science',
        skills: 'HTML, CSS, JavaScript, React, TypeScript, Python',
        headline: 'Full-stack web developer focused on accessible React interfaces and TypeScript.',
        bio: 'Computer science graduate with production internship experience shipping responsive SaaS dashboards, design systems, and RESTful APIs.',
        experienceYears: 1,
        expectedSalary: 650000,
        noticePeriod: 'Immediate',
        openToWork: true,
        portfolioUrl: 'https://github.com/aarav-sharma-demo',
        defaultResumeName: 'Aarav_Sharma_Master_Resume.pdf',
        defaultResumeStoredName: sampleProfileResume1,
        savedJobIds: ['j2', 'j5'],
        followedCompanies: ['BrightTech', 'CodeNest'],
        jobAlerts: [
          {
            id: 'alert_1',
            keyword: 'React',
            location: 'Bengaluru',
            workMode: 'Hybrid',
            minSalary: 500000,
            createdAt: now,
          },
        ],
        notifications: [
          {
            id: 'notif_1',
            title: 'Invitation to apply from CodeNest',
            message: 'Rohan Kulkarni invited you to review Backend Node.js Engineer (Remote).',
            jobId: 'j5',
            createdAt: now,
            read: false,
          },
          {
            id: 'notif_2',
            title: 'Interview update from BrightTech',
            message: 'Priya Nair moved your Web Developer Intern application to Interview stage.',
            jobId: 'j1',
            createdAt: now,
            read: false,
          },
        ],
        createdAt: now,
      },
      {
        id: ananyaId,
        name: 'Ananya Rao',
        email: 'ananya@careerconnect.demo',
        passwordHash: hashPassword('demo123'),
        role: 'seeker',
        status: 'active',
        location: 'Mysuru, Karnataka',
        phone: '+91 97412 33445',
        education: 'MCA Computer Applications',
        skills: 'Python, SQL, Django, REST APIs, PostgreSQL',
        headline: 'Backend developer experienced in Python microservices and relational databases.',
        bio: 'Passionate about reliable API architecture, query optimization, and automated test suites.',
        experienceYears: 2,
        expectedSalary: 720000,
        noticePeriod: '15 Days',
        openToWork: true,
        portfolioUrl: 'https://github.com/ananya-rao-demo',
        defaultResumeName: 'Ananya_Rao_CV.pdf',
        defaultResumeStoredName: sampleResume2,
        savedJobIds: ['j1'],
        followedCompanies: ['CodeNest'],
        jobAlerts: [],
        notifications: [],
        createdAt: now,
      },
      {
        id: vikramId,
        name: 'Vikram Desai',
        email: 'vikram@careerconnect.demo',
        passwordHash: hashPassword('demo123'),
        role: 'seeker',
        status: 'active',
        location: 'Pune, Maharashtra',
        phone: '+91 96118 88210',
        education: 'BDes Interaction Design',
        skills: 'UI Design, Figma, Design Systems, CSS',
        headline: 'Product designer crafting accessible web applications and token systems.',
        bio: '3 years designing B2B workflows, interactive prototypes, and WCAG-compliant design systems.',
        experienceYears: 3,
        expectedSalary: 850000,
        noticePeriod: '30 Days',
        openToWork: true,
        portfolioUrl: 'https://github.com/vikram-desai-demo',
        defaultResumeName: 'Vikram_Desai_Portfolio_CV.pdf',
        defaultResumeStoredName: sampleResume3,
        savedJobIds: [],
        followedCompanies: ['PixelWorks'],
        jobAlerts: [],
        notifications: [],
        createdAt: now,
      },
      {
        id: demoRecruiterId,
        name: 'Priya Nair',
        email: 'recruiter@careerconnect.demo',
        passwordHash: hashPassword('demo123'),
        role: 'recruiter',
        status: 'active',
        company: 'BrightTech',
        companyIndustry: 'Enterprise SaaS & Cloud',
        companySize: '200-500 employees',
        companyAbout:
          'BrightTech builds enterprise workflow automation and developer productivity platforms used across India and APAC.',
        companyWebsite: 'https://brighttech.example.com',
        location: 'Bengaluru, Karnataka',
        createdAt: now,
      },
      {
        id: rohanId,
        name: 'Rohan Kulkarni',
        email: 'rohan@codenest.demo',
        passwordHash: hashPassword('demo123'),
        role: 'recruiter',
        status: 'active',
        company: 'CodeNest',
        companyIndustry: 'Developer Infrastructure',
        companySize: '50-200 employees',
        companyAbout:
          'CodeNest builds resilient backend APIs, distributed queues, and data infrastructure for modern hiring teams.',
        companyWebsite: 'https://codenest.example.com',
        location: 'Mysuru, Karnataka',
        createdAt: now,
      },
      {
        id: meeraId,
        name: 'Meera Iyer',
        email: 'meera@pixelworks.demo',
        passwordHash: hashPassword('demo123'),
        role: 'recruiter',
        status: 'active',
        company: 'PixelWorks',
        companyIndustry: 'Digital Product & Design Studio',
        companySize: '20-50 employees',
        companyAbout:
          'PixelWorks partners with growth-stage startups to design accessible, high-craft web and mobile products.',
        companyWebsite: 'https://pixelworks.example.com',
        location: 'Hubballi, Karnataka',
        createdAt: now,
      },
      {
        id: demoAdminId,
        name: 'Portal Admin',
        email: adminEmail,
        passwordHash: hashPassword(adminPassword),
        role: 'admin',
        status: 'active',
        createdAt: now,
      },
    ],
    jobs: [
      {
        id: 'j1',
        title: 'Web Developer Intern',
        company: 'BrightTech',
        department: 'Frontend Platform',
        location: 'Bengaluru, Karnataka',
        skills: 'HTML, CSS, JavaScript, React',
        type: 'Internship',
        workMode: 'Hybrid',
        experienceLevel: 'Entry',
        salary: 180000,
        openings: 3,
        deadline: '2027-02-15',
        status: 'open',
        recruiterId: demoRecruiterId,
        recruiter: 'Priya Nair',
        email: 'recruiter@careerconnect.demo',
        description:
          'Collaborate with senior frontend engineers to build responsive web modules, accessible forms, and analytics dashboard components.',
        benefits: 'Mentorship, PPO conversion path, flexible hybrid schedule',
        createdAt: now,
      },
      {
        id: 'j2',
        title: 'Frontend React Engineer',
        company: 'BrightTech',
        department: 'Core Product UI',
        location: 'Bengaluru, Karnataka',
        skills: 'React, TypeScript, Tailwind CSS, REST APIs',
        type: 'Full-time',
        workMode: 'Hybrid',
        experienceLevel: 'Mid',
        salary: 750000,
        openings: 2,
        deadline: '2027-03-01',
        status: 'open',
        recruiterId: demoRecruiterId,
        recruiter: 'Priya Nair',
        email: 'recruiter@careerconnect.demo',
        description:
          'Own customer-facing React and TypeScript interfaces with strong focus on performance, accessibility, and automated testing.',
        benefits: 'Health insurance, learning stipend, hybrid work',
        createdAt: now,
      },
      {
        id: 'j3',
        title: 'Python Developer',
        company: 'CodeNest',
        department: 'Backend Services',
        location: 'Mysuru, Karnataka',
        skills: 'Python, SQL, Django, REST APIs',
        type: 'Full-time',
        workMode: 'On-site',
        experienceLevel: 'Mid',
        salary: 540000,
        openings: 2,
        deadline: '2027-02-28',
        status: 'open',
        recruiterId: rohanId,
        recruiter: 'Rohan Kulkarni',
        email: 'rohan@codenest.demo',
        description:
          'Develop and maintain scalable Python backend services, database schemas, and internal analytics pipelines.',
        benefits: 'Relocation assistance, health coverage, annual bonus',
        createdAt: now,
      },
      {
        id: 'j4',
        title: 'UI Designer',
        company: 'PixelWorks',
        department: 'Design Systems',
        location: 'Hubballi, Karnataka',
        skills: 'UI Design, Figma, Design Systems, CSS',
        type: 'Part-time',
        workMode: 'Remote',
        experienceLevel: 'Mid',
        salary: 320000,
        openings: 1,
        deadline: '2027-02-20',
        status: 'open',
        recruiterId: meeraId,
        recruiter: 'Meera Iyer',
        email: 'meera@pixelworks.demo',
        description:
          'Design clean, accessible user interfaces, wireframes, and interactive prototypes for B2B SaaS clients.',
        benefits: '100% remote, flexible hours, Figma Pro seat',
        createdAt: now,
      },
      {
        id: 'j5',
        title: 'Backend Node.js Engineer',
        company: 'CodeNest',
        department: 'Platform Architecture',
        location: 'Remote, India',
        skills: 'Node.js, TypeScript, Express, SQL',
        type: 'Full-time',
        workMode: 'Remote',
        experienceLevel: 'Senior',
        salary: 1200000,
        openings: 1,
        deadline: '2027-03-15',
        status: 'open',
        recruiterId: rohanId,
        recruiter: 'Rohan Kulkarni',
        email: 'rohan@codenest.demo',
        description:
          'Lead API architecture, security hardening, and high-throughput service design for distributed hiring platforms.',
        benefits: 'Remote workstation allowance, ESOPs, medical cover',
        createdAt: now,
      },
      {
        id: 'j6',
        title: 'Java Developer',
        company: 'BrightTech',
        department: 'Enterprise Integrations',
        location: 'Hyderabad, Telangana',
        skills: 'Java, OOP, Spring Boot, SQL',
        type: 'Full-time',
        workMode: 'On-site',
        experienceLevel: 'Entry',
        salary: 480000,
        openings: 4,
        deadline: '2027-03-10',
        status: 'open',
        recruiterId: demoRecruiterId,
        recruiter: 'Priya Nair',
        email: 'recruiter@careerconnect.demo',
        description:
          'Build and test enterprise Java modules and REST integrations alongside our platform engineering squad.',
        benefits: 'Structured onboarding, health insurance, meals',
        createdAt: now,
      },
    ],
    applications: [
      {
        id: 'app_seed_1',
        jobId: 'j1',
        jobTitle: 'Web Developer Intern',
        company: 'BrightTech',
        recruiterId: demoRecruiterId,
        recruiterEmail: 'recruiter@careerconnect.demo',
        applicantId: demoSeekerId,
        name: 'Aarav Sharma',
        email: 'seeker@careerconnect.demo',
        phone: '+91 98450 11223',
        education: 'BE Computer Science',
        candidateSkills: 'HTML, CSS, JavaScript, React, TypeScript',
        coverNote: 'Built three responsive React dashboards during final year coursework.',
        recruiterNote: 'Strong HTML/React fundamentals. Technical interview scheduled.',
        interview: {
          date: '2026-12-18 15:00 IST',
          mode: 'Video Call',
          locationOrLink: 'https://meet.brighttech.example.com/aarav-screen',
        },
        messages: [
          {
            id: 'msg_seed_1',
            senderId: demoRecruiterId,
            senderName: 'Priya Nair',
            senderRole: 'recruiter',
            body: 'Hi Aarav, we liked your React portfolio. Please join the 30-min technical discussion on Dec 18 at 3:00 PM IST.',
            createdAt: now,
          },
          {
            id: 'msg_seed_2',
            senderId: demoSeekerId,
            senderName: 'Aarav Sharma',
            senderRole: 'seeker',
            body: 'Thank you Priya! Confirmed for Dec 18 at 3:00 PM IST.',
            createdAt: now,
          },
        ],
        resumeName: 'Aarav_Sharma_Resume.pdf',
        resumeStoredName: sampleResume1,
        date: '10/12/2026',
        createdAt: now,
        status: 'Interview',
      },
      {
        id: 'app_seed_2',
        jobId: 'j4',
        jobTitle: 'UI Designer',
        company: 'PixelWorks',
        recruiterId: meeraId,
        recruiterEmail: 'meera@pixelworks.demo',
        applicantId: vikramId,
        name: 'Vikram Desai',
        email: 'vikram@careerconnect.demo',
        phone: '+91 96118 88210',
        education: 'BDes Interaction Design',
        candidateSkills: 'UI Design, Figma, Design Systems, CSS',
        coverNote: 'Maintained a component token library across 4 SaaS products.',
        recruiterNote: 'Portfolio review in progress with design lead.',
        messages: [],
        resumeName: 'Vikram_Desai_Resume.pdf',
        resumeStoredName: sampleResume3,
        date: '11/12/2026',
        createdAt: now,
        status: 'Under Review',
      },
      {
        id: 'app_seed_3',
        jobId: 'j3',
        jobTitle: 'Python Developer',
        company: 'CodeNest',
        recruiterId: rohanId,
        recruiterEmail: 'rohan@codenest.demo',
        applicantId: ananyaId,
        name: 'Ananya Rao',
        email: 'ananya@careerconnect.demo',
        phone: '+91 97412 33445',
        education: 'MCA Computer Applications',
        candidateSkills: 'Python, SQL, Django, REST APIs',
        coverNote: '2 years developing REST backends and PostgreSQL queries.',
        recruiterNote: '',
        messages: [],
        resumeName: 'Ananya_Rao_Resume.pdf',
        resumeStoredName: sampleResume2,
        date: '11/12/2026',
        createdAt: now,
        status: 'Applied',
      },
      {
        id: 'app_seed_4',
        jobId: 'j6',
        jobTitle: 'Java Developer',
        company: 'BrightTech',
        recruiterId: demoRecruiterId,
        recruiterEmail: 'recruiter@careerconnect.demo',
        applicantId: ananyaId,
        name: 'Ananya Rao',
        email: 'ananya@careerconnect.demo',
        phone: '+91 97412 33445',
        education: 'MCA Computer Applications',
        candidateSkills: 'Python, SQL, Django, REST APIs',
        coverNote: 'Interested in backend Java/SQL platform roles.',
        recruiterNote: 'Role requires core Spring Boot production experience.',
        messages: [],
        resumeName: 'Ananya_Rao_Resume.pdf',
        resumeStoredName: sampleResume2,
        date: '09/12/2026',
        createdAt: now,
        status: 'Rejected',
      },
    ],
    activityLogs: [
      {
        id: 'log_1',
        actorName: 'Priya Nair',
        actorRole: 'recruiter',
        action: 'Scheduled interview',
        target: 'Aarav Sharma · Web Developer Intern',
        createdAt: now,
      },
      {
        id: 'log_2',
        actorName: 'Ananya Rao',
        actorRole: 'seeker',
        action: 'Submitted application',
        target: 'Python Developer at CodeNest',
        createdAt: now,
      },
      {
        id: 'log_3',
        actorName: 'Rohan Kulkarni',
        actorRole: 'recruiter',
        action: 'Published job opening',
        target: 'Backend Node.js Engineer (Remote)',
        createdAt: now,
      },
    ],
  };
}

function migrateDbIfNeeded(raw: Partial<DatabaseSchema>): DatabaseSchema {
  if (!Array.isArray(raw.users) || !Array.isArray(raw.jobs) || !Array.isArray(raw.applications)) {
    return createInitialDb();
  }
  const users: StoredUser[] = raw.users.map((u) => ({
    ...u,
    status: u.status ?? 'active',
    savedJobIds: Array.isArray(u.savedJobIds) ? u.savedJobIds : [],
    followedCompanies: Array.isArray(u.followedCompanies) ? u.followedCompanies : [],
    jobAlerts: Array.isArray(u.jobAlerts) ? u.jobAlerts : [],
    notifications: Array.isArray(u.notifications) ? u.notifications : [],
    headline: u.headline ?? '',
    bio: u.bio ?? '',
    experienceYears: typeof u.experienceYears === 'number' ? u.experienceYears : 0,
    expectedSalary: typeof u.expectedSalary === 'number' ? u.expectedSalary : 0,
    noticePeriod: u.noticePeriod ?? 'Immediate',
    openToWork: u.openToWork ?? true,
    portfolioUrl: u.portfolioUrl ?? '',
    defaultResumeName: u.defaultResumeName ?? '',
    defaultResumeStoredName: u.defaultResumeStoredName ?? null,
    companyIndustry: u.companyIndustry ?? '',
    companySize: u.companySize ?? '',
    companyAbout: u.companyAbout ?? '',
    companyWebsite: u.companyWebsite ?? '',
  }));

  const jobs: StoredJob[] = raw.jobs.map((j) => ({
    ...j,
    workMode: j.workMode ?? 'On-site',
    experienceLevel: j.experienceLevel ?? 'Entry',
    openings: typeof j.openings === 'number' ? j.openings : 1,
    deadline: j.deadline ?? '2027-03-31',
    status: j.status ?? 'open',
    department: j.department ?? '',
    benefits: j.benefits ?? '',
  }));

  const applications: StoredApplication[] = raw.applications.map((a) => ({
    ...a,
    coverNote: a.coverNote ?? '',
    recruiterNote: a.recruiterNote ?? '',
    messages: Array.isArray(a.messages) ? a.messages : [],
  }));

  const activityLogs: ActivityLogItem[] = Array.isArray(raw.activityLogs)
    ? raw.activityLogs
    : [];

  return {
    version: 3,
    users,
    jobs,
    applications,
    activityLogs,
  };
}

function readDb(): DatabaseSchema {
  if (!fs.existsSync(DB_PATH)) {
    const initial = createInitialDb();
    writeDb(initial);
    return initial;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
    const migrated = migrateDbIfNeeded(parsed);
    if (parsed.version !== 3) {
      writeDb(migrated);
    }
    return migrated;
  } catch {
    const initial = createInitialDb();
    writeDb(initial);
    return initial;
  }
}

function writeDb(db: DatabaseSchema): void {
  const tmpPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

function recordActivity(
  db: DatabaseSchema,
  actor: {name: string; role: UserRole},
  action: string,
  target: string,
): void {
  db.activityLogs.unshift({
    id: makeId('log'),
    actorName: actor.name,
    actorRole: actor.role,
    action,
    target,
    createdAt: new Date().toISOString(),
  });
  if (db.activityLogs.length > 120) {
    db.activityLogs = db.activityLogs.slice(0, 120);
  }
}

function toPublicUser(user: StoredUser) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    status: user.status ?? 'active',
    company: user.company ?? '',
    companyIndustry: user.companyIndustry ?? '',
    companySize: user.companySize ?? '',
    companyAbout: user.companyAbout ?? '',
    companyWebsite: user.companyWebsite ?? '',
    location: user.location ?? '',
    phone: user.phone ?? '',
    education: user.education ?? '',
    skills: user.skills ?? '',
    headline: user.headline ?? '',
    bio: user.bio ?? '',
    experienceYears: user.experienceYears ?? 0,
    expectedSalary: user.expectedSalary ?? 0,
    noticePeriod: user.noticePeriod ?? 'Immediate',
    openToWork: user.openToWork ?? true,
    portfolioUrl: user.portfolioUrl ?? '',
    defaultResumeName: user.defaultResumeName ?? '',
    hasDefaultResume: Boolean(user.defaultResumeStoredName),
    savedJobIds: user.savedJobIds ?? [],
    followedCompanies: user.followedCompanies ?? [],
    jobAlerts: user.jobAlerts ?? [],
    notifications: user.notifications ?? [],
    createdAt: user.createdAt,
  };
}

function toPublicApplication(app: StoredApplication) {
  return {
    id: app.id,
    jobId: app.jobId,
    jobTitle: app.jobTitle,
    company: app.company,
    recruiterId: app.recruiterId,
    recruiterEmail: app.recruiterEmail,
    applicantId: app.applicantId,
    name: app.name,
    email: app.email,
    phone: app.phone,
    education: app.education,
    candidateSkills: app.candidateSkills,
    coverNote: app.coverNote ?? '',
    recruiterNote: app.recruiterNote ?? '',
    interview: app.interview,
    messages: app.messages ?? [],
    resumeName: app.resumeName,
    hasResumeFile: Boolean(app.resumeStoredName),
    date: app.date,
    createdAt: app.createdAt,
    status: app.status,
  };
}

function getOptionalAuthUser(req: Request, db: DatabaseSchema): StoredUser | null {
  const header = req.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) return null;
  const verified = verifyToken(token);
  if (!verified) return null;
  const user = db.users.find((u) => u.id === verified.sub);
  if (!user || user.status === 'suspended') return null;
  return user;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7).trim() : '';

  if (!token) {
    res.status(401).json({error: 'Authentication required.'});
    return;
  }
  const verified = verifyToken(token);
  if (!verified) {
    res.status(401).json({error: 'Session expired or invalid. Please sign in again.'});
    return;
  }
  const db = readDb();
  const user = db.users.find((u) => u.id === verified.sub);
  if (!user) {
    res.status(401).json({error: 'Account not found.'});
    return;
  }
  if (user.status === 'suspended') {
    res.status(403).json({error: 'Your account has been suspended by an administrator.'});
    return;
  }
  req.authUser = user;
  next();
}

const app = express();
app.use(express.json({limit: '8mb'}));

app.get('/api/health', (_req, res) => {
  res.json({ok: true});
});

// Public registration (Job Seeker or Recruiter)
app.post('/api/auth/register', (req, res) => {
  const name = cleanText(req.body?.name, 100);
  const email = cleanText(req.body?.email, 160).toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role as UserRole;
  const company = cleanText(req.body?.company, 120);

  if (!name || name.length < 2) {
    res.status(400).json({error: 'Please enter your full name (at least 2 characters).'});
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({error: 'Please enter a valid email address.'});
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({error: 'Password must be between 6 and 128 characters.'});
    return;
  }
  if (role !== 'seeker' && role !== 'recruiter') {
    res.status(400).json({error: 'Public registration is available for Job Seekers and Recruiters.'});
    return;
  }

  const db = readDb();
  if (db.users.some((u) => u.email.toLowerCase() === email)) {
    res.status(409).json({error: 'An account with this email already exists. Please sign in.'});
    return;
  }

  const newUser: StoredUser = {
    id: makeId('usr'),
    name,
    email,
    passwordHash: hashPassword(password),
    role,
    status: 'active',
    company: role === 'recruiter' ? company : '',
    companyIndustry: '',
    companySize: '',
    companyAbout: '',
    companyWebsite: '',
    location: '',
    phone: '',
    education: '',
    skills: '',
    headline: '',
    bio: '',
    experienceYears: 0,
    expectedSalary: 0,
    noticePeriod: 'Immediate',
    openToWork: role === 'seeker',
    portfolioUrl: '',
    defaultResumeName: '',
    defaultResumeStoredName: null,
    savedJobIds: [],
    followedCompanies: [],
    jobAlerts: [],
    notifications: [],
    createdAt: new Date().toISOString(),
  };

  db.users.push(newUser);
  recordActivity(
    db,
    {name: newUser.name, role: newUser.role},
    `Registered as ${role === 'recruiter' ? 'Recruiter' : 'Job Seeker'}`,
    newUser.email,
  );
  writeDb(db);

  const token = signToken(newUser.id, newUser.role);
  res.status(201).json({token, user: toPublicUser(newUser)});
});

// Login
app.post('/api/auth/login', (req, res) => {
  const email = cleanText(req.body?.email, 160).toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!isValidEmail(email) || !password) {
    res.status(400).json({error: 'Email and password are required.'});
    return;
  }

  const db = readDb();
  const user = db.users.find((u) => u.email.toLowerCase() === email);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    res.status(401).json({error: 'Invalid email or password.'});
    return;
  }
  if (user.status === 'suspended') {
    res.status(403).json({error: 'This account is suspended. Contact an administrator.'});
    return;
  }

  const token = signToken(user.id, user.role);
  res.json({token, user: toPublicUser(user)});
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({user: toPublicUser(req.authUser!)});
});

app.put('/api/auth/profile', requireAuth, (req: AuthenticatedRequest, res) => {
  const authUser = req.authUser!;
  const name = cleanText(req.body?.name, 100);
  const company = cleanText(req.body?.company, 120);
  const companyIndustry = cleanText(req.body?.companyIndustry, 100);
  const companySize = cleanText(req.body?.companySize, 60);
  const companyAbout = cleanText(req.body?.companyAbout, 800);
  const companyWebsite = cleanSafeUrl(req.body?.companyWebsite);
  const location = cleanText(req.body?.location, 120);
  const phone = cleanText(req.body?.phone, 32);
  const education = cleanText(req.body?.education, 140);
  const skills = cleanText(req.body?.skills, 260);
  const headline = cleanText(req.body?.headline, 220);
  const bio = cleanText(req.body?.bio, 800);
  const experienceYears = Math.max(0, Math.min(50, Number(req.body?.experienceYears) || 0));
  const expectedSalary = Math.max(0, Math.min(100000000, Number(req.body?.expectedSalary) || 0));
  const rawNotice = cleanText(req.body?.noticePeriod, 30);
  const noticePeriod: NoticePeriod =
    rawNotice === '15 Days' || rawNotice === '30 Days' || rawNotice === '60+ Days'
      ? rawNotice
      : 'Immediate';
  const openToWork =
    typeof req.body?.openToWork === 'boolean'
      ? req.body.openToWork
      : authUser.openToWork ?? true;
  const portfolioUrl = cleanSafeUrl(req.body?.portfolioUrl);

  if (!name || name.length < 2) {
    res.status(400).json({error: 'Name must be at least 2 characters.'});
    return;
  }

  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === authUser.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }

  db.users[idx] = {
    ...db.users[idx],
    name,
    company: company || db.users[idx].company,
    companyIndustry:
      typeof req.body?.companyIndustry === 'string'
        ? companyIndustry
        : db.users[idx].companyIndustry,
    companySize:
      typeof req.body?.companySize === 'string'
        ? companySize
        : db.users[idx].companySize,
    companyAbout:
      typeof req.body?.companyAbout === 'string'
        ? companyAbout
        : db.users[idx].companyAbout,
    companyWebsite:
      typeof req.body?.companyWebsite === 'string'
        ? companyWebsite
        : db.users[idx].companyWebsite,
    location: typeof req.body?.location === 'string' ? location : db.users[idx].location,
    phone,
    education,
    skills,
    headline,
    bio,
    experienceYears,
    expectedSalary,
    noticePeriod,
    openToWork,
    portfolioUrl,
  };
  writeDb(db);
  res.json({user: toPublicUser(db.users[idx])});
});

// Upload master PDF resume to user profile (enables 1-click Quick Apply)
app.post('/api/auth/profile-resume', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const resumeName = cleanText(req.body?.resumeName, 160);
  const resumeBase64 = typeof req.body?.resumeBase64 === 'string' ? req.body.resumeBase64 : '';

  if (!resumeName || !resumeBase64) {
    res.status(400).json({error: 'Please select a PDF file to upload.'});
    return;
  }

  const cleanBase64 = resumeBase64.includes(',') ? resumeBase64.split(',')[1] : resumeBase64;
  const pdfBuffer = Buffer.from(cleanBase64, 'base64');

  if (pdfBuffer.length === 0 || pdfBuffer.length > 5 * 1024 * 1024) {
    res.status(400).json({error: 'Resume PDF must be non-empty and under 5 MB.'});
    return;
  }
  if (pdfBuffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    res.status(400).json({error: 'Uploaded file is not a valid PDF document.'});
    return;
  }

  const storedName = `profile_${path.basename(user.id)}.pdf`;
  const targetPath = path.resolve(RESUMES_DIR, path.basename(storedName));
  if (!targetPath.startsWith(RESUMES_DIR + path.sep)) {
    res.status(400).json({error: 'Invalid resume destination.'});
    return;
  }
  fs.writeFileSync(targetPath, pdfBuffer);

  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }
  db.users[idx].defaultResumeName = resumeName.replace(/[^\w.\- ]+/g, '_');
  db.users[idx].defaultResumeStoredName = storedName;
  writeDb(db);
  res.json({user: toPublicUser(db.users[idx])});
});

// Download user's own default profile resume
app.get('/api/auth/profile-resume', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (!user.defaultResumeStoredName) {
    res.status(404).json({error: 'No master resume saved on profile.'});
    return;
  }
  const filePath = path.resolve(RESUMES_DIR, path.basename(user.defaultResumeStoredName));
  if (!filePath.startsWith(RESUMES_DIR + path.sep) || !fs.existsSync(filePath)) {
    res.status(404).json({error: 'Resume file missing on disk.'});
    return;
  }
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader(
    'Content-Disposition',
    `inline; filename="${user.defaultResumeName || 'resume.pdf'}"`,
  );
  fs.createReadStream(filePath).pipe(res);
});

// Mark notifications read
app.patch('/api/notifications/read', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }
  db.users[idx].notifications = (db.users[idx].notifications ?? []).map((n) => ({
    ...n,
    read: true,
  }));
  writeDb(db);
  res.json({user: toPublicUser(db.users[idx])});
});

// Job Alerts (Naukri-style saved search alerts)
app.post('/api/job-alerts', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const keyword = cleanText(req.body?.keyword, 80);
  const location = cleanText(req.body?.location, 80);
  const rawMode = cleanText(req.body?.workMode, 20);
  const workMode: WorkMode | '' =
    rawMode === 'On-site' || rawMode === 'Hybrid' || rawMode === 'Remote' ? rawMode : '';
  const minSalary = Math.max(0, Number(req.body?.minSalary) || 0);

  if (!keyword && !location && !workMode && minSalary <= 0) {
    res.status(400).json({error: 'Specify at least one criterion for your job alert.'});
    return;
  }

  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }
  const existing = db.users[idx].jobAlerts ?? [];
  if (existing.length >= 10) {
    res.status(400).json({error: 'Maximum 10 saved job alerts allowed.'});
    return;
  }

  const newAlert: JobAlert = {
    id: makeId('alert'),
    keyword,
    location,
    workMode,
    minSalary,
    createdAt: new Date().toISOString(),
  };

  db.users[idx].jobAlerts = [newAlert, ...existing];
  writeDb(db);
  res.status(201).json({jobAlerts: db.users[idx].jobAlerts});
});

app.delete('/api/job-alerts/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const alertId = cleanText(req.params.id, 80);
  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }
  db.users[idx].jobAlerts = (db.users[idx].jobAlerts ?? []).filter((a) => a.id !== alertId);
  writeDb(db);
  res.json({jobAlerts: db.users[idx].jobAlerts});
});

// Companies Directory & Follow (LinkedIn-style company pages)
app.get('/api/companies', (req, res) => {
  const db = readDb();
  const viewer = getOptionalAuthUser(req, db);
  const followedSet = new Set(viewer?.followedCompanies ?? []);

  const map = new Map<
    string,
    {
      name: string;
      industry: string;
      size: string;
      location: string;
      about: string;
      website: string;
      openJobs: number;
      followerCount: number;
      isFollowing: boolean;
    }
  >();

  for (const u of db.users) {
    if (u.role === 'recruiter' && u.status === 'active' && u.company) {
      const key = u.company.trim();
      if (!map.has(key)) {
        map.set(key, {
          name: key,
          industry: u.companyIndustry || 'Technology & Product',
          size: u.companySize || '50-200 employees',
          location: u.location || 'India',
          about:
            u.companyAbout ||
            `${key} hires engineers, designers, and product specialists on CareerConnect.`,
          website: u.companyWebsite || '',
          openJobs: 0,
          followerCount: 0,
          isFollowing: followedSet.has(key),
        });
      }
    }
  }

  for (const job of db.jobs) {
    const key = job.company.trim();
    const existing = map.get(key);
    if (existing) {
      if (job.status === 'open') existing.openJobs += 1;
    } else {
      map.set(key, {
        name: key,
        industry: 'Technology',
        size: '50-200 employees',
        location: job.location,
        about: `${key} is actively hiring on CareerConnect.`,
        website: '',
        openJobs: job.status === 'open' ? 1 : 0,
        followerCount: 0,
        isFollowing: followedSet.has(key),
      });
    }
  }

  for (const u of db.users) {
    for (const c of u.followedCompanies ?? []) {
      const entry = map.get(c);
      if (entry) entry.followerCount += 1;
    }
  }

  res.json({companies: Array.from(map.values())});
});

app.post('/api/companies/:name/follow', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const companyName = cleanText(decodeURIComponent(req.params.name || ''), 120);
  if (!companyName) {
    res.status(400).json({error: 'Company name is required.'});
    return;
  }

  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }

  const current = new Set(db.users[idx].followedCompanies ?? []);
  if (current.has(companyName)) {
    current.delete(companyName);
  } else {
    current.add(companyName);
  }
  db.users[idx].followedCompanies = Array.from(current);
  writeDb(db);
  res.json({followedCompanies: db.users[idx].followedCompanies});
});

// Toggle saved job bookmark (Job Seeker)
app.post('/api/jobs/:id/save', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const jobId = cleanText(req.params.id, 80);
  const db = readDb();
  const jobExists = db.jobs.some((j) => j.id === jobId);
  if (!jobExists) {
    res.status(404).json({error: 'Job not found.'});
    return;
  }

  const idx = db.users.findIndex((u) => u.id === user.id);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }

  const currentSaved = new Set(db.users[idx].savedJobIds ?? []);
  if (currentSaved.has(jobId)) {
    currentSaved.delete(jobId);
  } else {
    currentSaved.add(jobId);
  }
  db.users[idx].savedJobIds = Array.from(currentSaved);
  writeDb(db);
  res.json({savedJobIds: db.users[idx].savedJobIds});
});

// List jobs
app.get('/api/jobs', (req, res) => {
  const q = cleanText(req.query.q, 100).toLowerCase();
  const loc = cleanText(req.query.location, 100).toLowerCase();
  const typ = cleanText(req.query.type, 40);
  const workMode = cleanText(req.query.workMode, 40);
  const experienceLevel = cleanText(req.query.experienceLevel, 40);
  const minSalary = Number(req.query.minSalary) || 0;

  const db = readDb();
  const filtered = db.jobs
    .filter((job) => {
      const matchesQ =
        !q || `${job.title} ${job.skills} ${job.company} ${job.department || ''}`.toLowerCase().includes(q);
      const matchesLoc = !loc || job.location.toLowerCase().includes(loc);
      const matchesType = !typ || job.type === typ;
      const matchesMode = !workMode || job.workMode === workMode;
      const matchesExp = !experienceLevel || job.experienceLevel === experienceLevel;
      const matchesSalary = job.salary >= minSalary;
      return matchesQ && matchesLoc && matchesType && matchesMode && matchesExp && matchesSalary;
    })
    .map((job) => ({
      ...job,
      applicantCount: db.applications.filter((a) => a.jobId === job.id).length,
    }));

  res.json({jobs: filtered});
});

// Create job (Recruiter or Admin)
app.post('/api/jobs', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (user.role !== 'recruiter' && user.role !== 'admin') {
    res.status(403).json({error: 'Only recruiters or admins can post jobs.'});
    return;
  }

  const title = cleanText(req.body?.title, 120);
  const company = cleanText(req.body?.company, 120);
  const department = cleanText(req.body?.department, 80);
  const location = cleanText(req.body?.location, 120);
  const type = req.body?.type as JobType;
  const workMode = (req.body?.workMode as WorkMode) || 'On-site';
  const experienceLevel = (req.body?.experienceLevel as ExperienceLevel) || 'Entry';
  const salary = Number(req.body?.salary);
  const openings = Math.max(1, Math.min(100, Number(req.body?.openings) || 1));
  const deadline = cleanText(req.body?.deadline, 20) || '2027-03-31';
  const skills = cleanText(req.body?.skills, 220);
  const recruiter = cleanText(req.body?.recruiter, 100) || user.name;
  const email = cleanText(req.body?.email, 160) || user.email;
  const description = cleanText(req.body?.description, 1500);
  const benefits = cleanText(req.body?.benefits, 300);

  if (!title || !company || !location || !skills) {
    res.status(400).json({error: 'Job title, company, location, and skills are required.'});
    return;
  }
  if (type !== 'Full-time' && type !== 'Part-time' && type !== 'Internship') {
    res.status(400).json({error: 'Invalid job type.'});
    return;
  }
  if (workMode !== 'On-site' && workMode !== 'Hybrid' && workMode !== 'Remote') {
    res.status(400).json({error: 'Invalid work mode.'});
    return;
  }
  if (experienceLevel !== 'Entry' && experienceLevel !== 'Mid' && experienceLevel !== 'Senior') {
    res.status(400).json({error: 'Invalid experience level.'});
    return;
  }
  if (!Number.isFinite(salary) || salary < 0 || salary > 100000000) {
    res.status(400).json({error: 'Salary must be a valid non-negative number.'});
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({error: 'Valid contact email is required.'});
    return;
  }

  const db = readDb();
  const newJob: StoredJob = {
    id: makeId('job'),
    title,
    company,
    department,
    location,
    skills,
    type,
    workMode,
    experienceLevel,
    salary,
    openings,
    deadline,
    status: 'open',
    recruiterId: user.id,
    recruiter,
    email,
    description,
    benefits,
    createdAt: new Date().toISOString(),
  };

  db.jobs.unshift(newJob);
  const userIdx = db.users.findIndex((u) => u.id === user.id);
  if (userIdx !== -1 && !db.users[userIdx].company) {
    db.users[userIdx].company = company;
  }
  recordActivity(db, {name: user.name, role: user.role}, 'Posted job opening', `${title} (${company})`);
  writeDb(db);
  res.status(201).json({job: {...newJob, applicantCount: 0}});
});

// Update job details or open/close status
app.patch('/api/jobs/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const jobId = cleanText(req.params.id, 80);
  const db = readDb();
  const idx = db.jobs.findIndex((j) => j.id === jobId);

  if (idx === -1) {
    res.status(404).json({error: 'Job not found.'});
    return;
  }

  const existing = db.jobs[idx];
  if (user.role !== 'admin' && existing.recruiterId !== user.id) {
    res.status(403).json({error: 'You do not have permission to edit this job.'});
    return;
  }

  const nextStatus = req.body?.status;
  if (nextStatus !== undefined && nextStatus !== 'open' && nextStatus !== 'closed') {
    res.status(400).json({error: 'Invalid job status.'});
    return;
  }

  const updated: StoredJob = {
    ...existing,
    title: cleanText(req.body?.title, 120) || existing.title,
    location: cleanText(req.body?.location, 120) || existing.location,
    skills: cleanText(req.body?.skills, 220) || existing.skills,
    description:
      typeof req.body?.description === 'string'
        ? cleanText(req.body.description, 1500)
        : existing.description,
    benefits:
      typeof req.body?.benefits === 'string'
        ? cleanText(req.body.benefits, 300)
        : existing.benefits,
    salary:
      req.body?.salary !== undefined && Number.isFinite(Number(req.body.salary)) && Number(req.body.salary) >= 0
        ? Number(req.body.salary)
        : existing.salary,
    workMode:
      req.body?.workMode === 'On-site' || req.body?.workMode === 'Hybrid' || req.body?.workMode === 'Remote'
        ? req.body.workMode
        : existing.workMode,
    experienceLevel:
      req.body?.experienceLevel === 'Entry' || req.body?.experienceLevel === 'Mid' || req.body?.experienceLevel === 'Senior'
        ? req.body.experienceLevel
        : existing.experienceLevel,
    status: nextStatus ?? existing.status,
  };

  db.jobs[idx] = updated;
  recordActivity(
    db,
    {name: user.name, role: user.role},
    nextStatus && nextStatus !== existing.status ? `Marked job ${nextStatus}` : 'Updated job opening',
    updated.title,
  );
  writeDb(db);
  res.json({
    job: {
      ...updated,
      applicantCount: db.applications.filter((a) => a.jobId === updated.id).length,
    },
  });
});

// Delete job
app.delete('/api/jobs/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const jobId = cleanText(req.params.id, 80);
  const db = readDb();
  const job = db.jobs.find((j) => j.id === jobId);

  if (!job) {
    res.status(404).json({error: 'Job not found.'});
    return;
  }
  if (user.role !== 'admin' && job.recruiterId !== user.id) {
    res.status(403).json({error: 'You do not have permission to remove this job.'});
    return;
  }

  db.jobs = db.jobs.filter((j) => j.id !== jobId);
  recordActivity(db, {name: user.name, role: user.role}, 'Removed job posting', `${job.title} (${job.company})`);
  writeDb(db);
  res.json({ok: true});
});

// Recruiter Candidate Search (Resdex / LinkedIn Talent Search)
app.get('/api/recruiter/candidates', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (user.role !== 'recruiter' && user.role !== 'admin') {
    res.status(403).json({error: 'Recruiter or Admin access required.'});
    return;
  }

  const q = cleanText(req.query.q, 100).toLowerCase();
  const loc = cleanText(req.query.location, 80).toLowerCase();
  const minExp = Number(req.query.minExp) || 0;

  const db = readDb();
  const candidates = db.users
    .filter((u) => u.role === 'seeker' && u.status === 'active')
    .filter((u) => {
      const matchesQ =
        !q ||
        `${u.name} ${u.skills || ''} ${u.headline || ''} ${u.education || ''}`
          .toLowerCase()
          .includes(q);
      const matchesLoc = !loc || (u.location || '').toLowerCase().includes(loc);
      const matchesExp = (u.experienceYears ?? 0) >= minExp;
      return matchesQ && matchesLoc && matchesExp;
    })
    .map((u) => ({
      id: u.id,
      name: u.name,
      headline: u.headline || '',
      location: u.location || 'India',
      education: u.education || '',
      skills: u.skills || '',
      experienceYears: u.experienceYears ?? 0,
      expectedSalary: u.expectedSalary ?? 0,
      noticePeriod: u.noticePeriod || 'Immediate',
      openToWork: u.openToWork ?? true,
      portfolioUrl: u.portfolioUrl || '',
      hasDefaultResume: Boolean(u.defaultResumeStoredName),
    }));

  res.json({candidates});
});

// Recruiter Invite Candidate to Apply
app.post('/api/recruiter/invite', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (user.role !== 'recruiter' && user.role !== 'admin') {
    res.status(403).json({error: 'Recruiter or Admin access required.'});
    return;
  }

  const candidateId = cleanText(req.body?.candidateId, 80);
  const jobId = cleanText(req.body?.jobId, 80);
  const note = cleanText(req.body?.note, 300);

  const db = readDb();
  const candidateIdx = db.users.findIndex(
    (u) => u.id === candidateId && u.role === 'seeker' && u.status === 'active',
  );
  if (candidateIdx === -1) {
    res.status(404).json({error: 'Candidate not found.'});
    return;
  }
  const job = db.jobs.find((j) => j.id === jobId);
  if (!job) {
    res.status(404).json({error: 'Selected job not found.'});
    return;
  }
  if (user.role !== 'admin' && job.recruiterId !== user.id) {
    res.status(403).json({error: 'You can only invite candidates to your own job postings.'});
    return;
  }

  const notif: UserNotification = {
    id: makeId('notif'),
    title: `Invitation to apply from ${job.company}`,
    message:
      note ||
      `${user.name} invited you to apply for ${job.title} (${job.location}).`,
    jobId: job.id,
    createdAt: new Date().toISOString(),
    read: false,
  };

  db.users[candidateIdx].notifications = [
    notif,
    ...(db.users[candidateIdx].notifications ?? []),
  ].slice(0, 30);

  recordActivity(
    db,
    {name: user.name, role: user.role},
    'Invited candidate to apply',
    `${db.users[candidateIdx].name} · ${job.title}`,
  );
  writeDb(db);
  res.status(201).json({ok: true});
});

// List applications scoped by role
app.get('/api/applications', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const db = readDb();

  let list: StoredApplication[];
  if (user.role === 'admin') {
    list = db.applications;
  } else if (user.role === 'recruiter') {
    const ownedJobIds = new Set(
      db.jobs
        .filter((j) => j.recruiterId === user.id || j.email.toLowerCase() === user.email.toLowerCase())
        .map((j) => j.id),
    );
    list = db.applications.filter(
      (a) => ownedJobIds.has(a.jobId) || a.recruiterId === user.id,
    );
  } else {
    list = db.applications.filter(
      (a) => a.applicantId === user.id || a.email.toLowerCase() === user.email.toLowerCase(),
    );
  }

  res.json({applications: list.map(toPublicApplication)});
});

// Submit application (fresh PDF upload OR 1-Click Quick Apply using saved profile resume)
app.post('/api/applications', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const jobId = cleanText(req.body?.jobId, 80);
  const name = cleanText(req.body?.name, 100) || user.name;
  const email = cleanText(req.body?.email, 160).toLowerCase() || user.email.toLowerCase();
  const phone = cleanText(req.body?.phone, 32) || user.phone || '';
  const education = cleanText(req.body?.education, 140) || user.education || '';
  const candidateSkills = cleanText(req.body?.candidateSkills, 240) || user.skills || '';
  const coverNote = cleanText(req.body?.coverNote, 600);
  const useProfileResume = Boolean(req.body?.useProfileResume);

  if (!jobId || !name || !isValidEmail(email) || !phone || !education || !candidateSkills) {
    res.status(400).json({error: 'All required application fields (phone, education, skills) must be filled.'});
    return;
  }

  const db = readDb();
  const job = db.jobs.find((j) => j.id === jobId);
  if (!job) {
    res.status(404).json({error: 'The selected job no longer exists.'});
    return;
  }
  if (job.status === 'closed') {
    res.status(400).json({error: 'This job posting is closed and no longer accepting applications.'});
    return;
  }

  const duplicate = db.applications.some(
    (a) =>
      a.jobId === job.id &&
      (a.applicantId === user.id || a.email.toLowerCase() === email),
  );
  if (duplicate) {
    res.status(409).json({error: 'You have already applied for this job.'});
    return;
  }

  const appId = makeId('app');
  const storedName = `${appId}.pdf`;
  const targetPath = path.resolve(RESUMES_DIR, path.basename(storedName));
  if (!targetPath.startsWith(RESUMES_DIR + path.sep)) {
    res.status(400).json({error: 'Invalid file destination.'});
    return;
  }

  let finalResumeName = '';

  if (useProfileResume) {
    if (!user.defaultResumeStoredName) {
      res.status(400).json({error: 'No master resume saved on your profile. Please upload a PDF.'});
      return;
    }
    const sourcePath = path.resolve(RESUMES_DIR, path.basename(user.defaultResumeStoredName));
    if (!sourcePath.startsWith(RESUMES_DIR + path.sep) || !fs.existsSync(sourcePath)) {
      res.status(400).json({error: 'Saved profile resume could not be located. Please upload a PDF.'});
      return;
    }
    fs.copyFileSync(sourcePath, targetPath);
    finalResumeName = user.defaultResumeName || 'Profile_Resume.pdf';
  } else {
    const resumeName = cleanText(req.body?.resumeName, 160);
    const resumeBase64 = typeof req.body?.resumeBase64 === 'string' ? req.body.resumeBase64 : '';

    if (!resumeName || !resumeBase64) {
      res.status(400).json({error: 'Please upload your resume in PDF format.'});
      return;
    }

    const cleanBase64 = resumeBase64.includes(',')
      ? resumeBase64.split(',')[1]
      : resumeBase64;
    const pdfBuffer = Buffer.from(cleanBase64, 'base64');

    if (pdfBuffer.length === 0 || pdfBuffer.length > 5 * 1024 * 1024) {
      res.status(400).json({error: 'Resume PDF must be non-empty and under 5 MB.'});
      return;
    }
    if (pdfBuffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
      res.status(400).json({error: 'Uploaded file is not a valid PDF document.'});
      return;
    }

    fs.writeFileSync(targetPath, pdfBuffer);
    finalResumeName = resumeName.replace(/[^\w.\- ]+/g, '_');
  }

  const newApp: StoredApplication = {
    id: appId,
    jobId: job.id,
    jobTitle: job.title,
    company: job.company,
    recruiterId: job.recruiterId,
    recruiterEmail: job.email,
    applicantId: user.id,
    name,
    email,
    phone,
    education,
    candidateSkills,
    coverNote,
    recruiterNote: '',
    messages: [],
    resumeName: finalResumeName,
    resumeStoredName: storedName,
    date: new Date().toLocaleDateString('en-IN'),
    createdAt: new Date().toISOString(),
    status: 'Applied',
  };

  db.applications.unshift(newApp);
  recordActivity(
    db,
    {name, role: user.role},
    'Submitted application',
    `${job.title} at ${job.company}`,
  );
  writeDb(db);
  res.status(201).json({application: toPublicApplication(newApp)});
});

// Update application status, recruiter feedback note & optional interview schedule
app.patch('/api/applications/:id/status', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const appId = cleanText(req.params.id, 80);
  const status = req.body?.status as ApplicationStatus;
  const recruiterNote =
    typeof req.body?.recruiterNote === 'string'
      ? cleanText(req.body.recruiterNote, 400)
      : undefined;

  const allowedStatuses: ApplicationStatus[] = [
    'Applied',
    'Under Review',
    'Shortlisted',
    'Interview',
    'Offered',
    'Rejected',
    'Withdrawn',
  ];
  if (!allowedStatuses.includes(status)) {
    res.status(400).json({error: 'Invalid application status.'});
    return;
  }

  const db = readDb();
  const idx = db.applications.findIndex((a) => a.id === appId);
  if (idx === -1) {
    res.status(404).json({error: 'Application not found.'});
    return;
  }

  const target = db.applications[idx];
  const job = db.jobs.find((j) => j.id === target.jobId);
  const isOwningRecruiter =
    user.role === 'recruiter' &&
    (target.recruiterId === user.id ||
      job?.recruiterId === user.id ||
      target.recruiterEmail.toLowerCase() === user.email.toLowerCase());
  const isApplicant =
    target.applicantId === user.id ||
    target.email.toLowerCase() === user.email.toLowerCase();

  if (status === 'Withdrawn') {
    if (!isApplicant && user.role !== 'admin') {
      res.status(403).json({error: 'Only the applicant can withdraw this application.'});
      return;
    }
  } else if (user.role !== 'admin' && !isOwningRecruiter) {
    res.status(403).json({error: 'You do not have permission to update this application.'});
    return;
  }

  let nextInterview = target.interview;
  if (req.body?.interview && typeof req.body.interview === 'object') {
    const ivDate = cleanText(req.body.interview.date, 60);
    const rawMode = cleanText(req.body.interview.mode, 30);
    const ivMode: InterviewSchedule['mode'] =
      rawMode === 'Phone' || rawMode === 'In-Person' ? rawMode : 'Video Call';
    const ivLoc = cleanText(req.body.interview.locationOrLink, 240);
    if (ivDate) {
      nextInterview = {
        date: ivDate,
        mode: ivMode,
        locationOrLink: ivLoc.toLowerCase().startsWith('javascript:') ? '' : ivLoc,
      };
    }
  }

  db.applications[idx] = {
    ...target,
    status,
    recruiterNote: recruiterNote !== undefined ? recruiterNote : target.recruiterNote,
    interview: nextInterview,
  };

  // Notify candidate on recruiter status changes
  if (status !== 'Withdrawn') {
    const seekerIdx = db.users.findIndex((u) => u.id === target.applicantId);
    if (seekerIdx !== -1) {
      const notif: UserNotification = {
        id: makeId('notif'),
        title: `Application status: ${status}`,
        message: `${target.company} updated "${target.jobTitle}" to ${status}.`,
        jobId: target.jobId,
        createdAt: new Date().toISOString(),
        read: false,
      };
      db.users[seekerIdx].notifications = [
        notif,
        ...(db.users[seekerIdx].notifications ?? []),
      ].slice(0, 30);
    }
  }

  recordActivity(
    db,
    {name: user.name, role: user.role},
    `Updated status to ${status}`,
    `${target.name} · ${target.jobTitle}`,
  );
  writeDb(db);
  res.json({application: toPublicApplication(db.applications[idx])});
});

// Two-way Application Messaging
app.post('/api/applications/:id/messages', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const appId = cleanText(req.params.id, 80);
  const body = cleanText(req.body?.body, 600);

  if (!body) {
    res.status(400).json({error: 'Message cannot be empty.'});
    return;
  }

  const db = readDb();
  const idx = db.applications.findIndex((a) => a.id === appId);
  if (idx === -1) {
    res.status(404).json({error: 'Application not found.'});
    return;
  }

  const target = db.applications[idx];
  const job = db.jobs.find((j) => j.id === target.jobId);
  const isApplicant =
    target.applicantId === user.id ||
    target.email.toLowerCase() === user.email.toLowerCase();
  const isOwningRecruiter =
    user.role === 'recruiter' &&
    (target.recruiterId === user.id ||
      job?.recruiterId === user.id ||
      target.recruiterEmail.toLowerCase() === user.email.toLowerCase());

  if (user.role !== 'admin' && !isApplicant && !isOwningRecruiter) {
    res.status(403).json({error: 'You do not have permission to message on this application.'});
    return;
  }

  const msg: ApplicationMessage = {
    id: makeId('msg'),
    senderId: user.id,
    senderName: user.name,
    senderRole: user.role,
    body,
    createdAt: new Date().toISOString(),
  };

  db.applications[idx].messages = [...(db.applications[idx].messages ?? []), msg];
  writeDb(db);
  res.status(201).json({application: toPublicApplication(db.applications[idx])});
});

// Download / view PDF resume (Bearer header only, strict path confinement)
app.get('/api/resumes/:applicationId', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const appId = cleanText(req.params.applicationId, 80);
  const db = readDb();
  const application = db.applications.find((a) => a.id === appId);

  if (!application || !application.resumeStoredName) {
    res.status(404).json({error: 'Resume file not found.'});
    return;
  }

  const job = db.jobs.find((j) => j.id === application.jobId);
  const isApplicant =
    application.applicantId === user.id ||
    application.email.toLowerCase() === user.email.toLowerCase();
  const isOwningRecruiter =
    user.role === 'recruiter' &&
    (application.recruiterId === user.id ||
      job?.recruiterId === user.id ||
      application.recruiterEmail.toLowerCase() === user.email.toLowerCase());

  if (user.role !== 'admin' && !isApplicant && !isOwningRecruiter) {
    res.status(403).json({error: 'You do not have permission to view this resume.'});
    return;
  }

  const filePath = path.resolve(RESUMES_DIR, path.basename(application.resumeStoredName));
  if (!filePath.startsWith(RESUMES_DIR + path.sep) || !fs.existsSync(filePath)) {
    res.status(404).json({error: 'Resume file missing on disk.'});
    return;
  }

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader(
    'Content-Disposition',
    `inline; filename="${application.resumeName || 'resume.pdf'}"`,
  );
  fs.createReadStream(filePath).pipe(res);
});

// Admin overview
app.get('/api/admin/overview', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  if (user.role !== 'admin') {
    res.status(403).json({error: 'Admin access required.'});
    return;
  }

  const db = readDb();
  const recruiters = db.users
    .filter((u) => u.role === 'recruiter')
    .map((r) => ({
      id: r.id,
      name: r.name,
      email: r.email,
      company: r.company || '—',
      location: r.location || '—',
      status: r.status ?? 'active',
      jobCount: db.jobs.filter((j) => j.recruiterId === r.id || j.email === r.email).length,
      createdAt: r.createdAt,
    }));

  const seekers = db.users
    .filter((u) => u.role === 'seeker')
    .map((s) => ({
      id: s.id,
      name: s.name,
      email: s.email,
      education: s.education || '—',
      skills: s.skills || '—',
      status: s.status ?? 'active',
      applicationCount: db.applications.filter(
        (a) => a.applicantId === s.id || a.email.toLowerCase() === s.email.toLowerCase(),
      ).length,
      createdAt: s.createdAt,
    }));

  const jobs = db.jobs.map((job) => ({
    ...job,
    applicantCount: db.applications.filter((a) => a.jobId === job.id).length,
  }));

  res.json({
    recruiters,
    seekers,
    jobs,
    applications: db.applications.map(toPublicApplication),
    activityLogs: db.activityLogs,
  });
});

// Admin: onboard recruiter account only
app.post('/api/admin/users', requireAuth, (req: AuthenticatedRequest, res) => {
  const authUser = req.authUser!;
  if (authUser.role !== 'admin') {
    res.status(403).json({error: 'Admin access required.'});
    return;
  }

  const name = cleanText(req.body?.name, 100);
  const email = cleanText(req.body?.email, 160).toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const role = req.body?.role as UserRole;
  const company = cleanText(req.body?.company, 120);

  if (!name || name.length < 2) {
    res.status(400).json({error: 'Full name must be at least 2 characters.'});
    return;
  }
  if (!isValidEmail(email)) {
    res.status(400).json({error: 'Please enter a valid email address.'});
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({error: 'Password must be between 6 and 128 characters.'});
    return;
  }
  if (role !== 'recruiter') {
    res.status(400).json({error: 'Admins can only add recruiter accounts; job seekers register directly.'});
    return;
  }

  const db = readDb();
  if (db.users.some((u) => u.email.toLowerCase() === email)) {
    res.status(409).json({error: 'An account with this email already exists.'});
    return;
  }

  const newUser: StoredUser = {
    id: makeId('usr'),
    name,
    email,
    passwordHash: hashPassword(password),
    role: 'recruiter',
    status: 'active',
    company,
    companyIndustry: '',
    companySize: '',
    companyAbout: '',
    companyWebsite: '',
    location: '',
    phone: '',
    education: '',
    skills: '',
    headline: '',
    bio: '',
    experienceYears: 0,
    expectedSalary: 0,
    noticePeriod: 'Immediate',
    openToWork: false,
    portfolioUrl: '',
    defaultResumeName: '',
    defaultResumeStoredName: null,
    savedJobIds: [],
    followedCompanies: [],
    jobAlerts: [],
    notifications: [],
    createdAt: new Date().toISOString(),
  };

  db.users.push(newUser);
  recordActivity(db, {name: authUser.name, role: 'admin'}, 'Onboarded recruiter', `${name} (${company || email})`);
  writeDb(db);
  res.status(201).json({user: toPublicUser(newUser)});
});

// Admin: activate or suspend recruiter / job seeker
app.patch('/api/admin/users/:id/status', requireAuth, (req: AuthenticatedRequest, res) => {
  const authUser = req.authUser!;
  if (authUser.role !== 'admin') {
    res.status(403).json({error: 'Admin access required.'});
    return;
  }

  const targetId = cleanText(req.params.id, 80);
  const status = req.body?.status;
  if (status !== 'active' && status !== 'suspended') {
    res.status(400).json({error: 'Status must be active or suspended.'});
    return;
  }
  if (targetId === authUser.id) {
    res.status(400).json({error: 'You cannot suspend your own admin account.'});
    return;
  }

  const db = readDb();
  const idx = db.users.findIndex((u) => u.id === targetId);
  if (idx === -1) {
    res.status(404).json({error: 'User not found.'});
    return;
  }

  db.users[idx] = {...db.users[idx], status};
  recordActivity(
    db,
    {name: authUser.name, role: 'admin'},
    status === 'suspended' ? 'Suspended user account' : 'Activated user account',
    `${db.users[idx].name} (${db.users[idx].role})`,
  );
  writeDb(db);
  res.json({user: toPublicUser(db.users[idx])});
});

// Admin: remove recruiter or job seeker
app.delete('/api/admin/users/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const authUser = req.authUser!;
  if (authUser.role !== 'admin') {
    res.status(403).json({error: 'Admin access required.'});
    return;
  }

  const targetId = cleanText(req.params.id, 80);
  if (targetId === authUser.id) {
    res.status(400).json({error: 'You cannot remove your own admin account.'});
    return;
  }

  const db = readDb();
  const target = db.users.find((u) => u.id === targetId);
  if (!target) {
    res.status(404).json({error: 'User not found.'});
    return;
  }

  db.users = db.users.filter((u) => u.id !== targetId);
  if (target.role === 'recruiter') {
    db.jobs = db.jobs.filter(
      (j) => j.recruiterId !== target.id && j.email.toLowerCase() !== target.email.toLowerCase(),
    );
  } else if (target.role === 'seeker') {
    db.applications = db.applications.filter(
      (a) => a.applicantId !== target.id && a.email.toLowerCase() !== target.email.toLowerCase(),
    );
  }
  recordActivity(db, {name: authUser.name, role: 'admin'}, 'Removed user account', `${target.name} (${target.role})`);
  writeDb(db);
  res.json({ok: true});
});

async function startServer() {
  const port = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`CareerConnect server listening on http://0.0.0.0:${port}`);
  });
}

startServer();
