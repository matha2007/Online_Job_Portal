# CareerConnect — Full-Stack Job Portal

CareerConnect is a full-stack recruitment and career platform built with **React 19**, **TypeScript**, **Tailwind CSS v4**, and an **Express** backend with persistent storage and server-side PDF resume handling.

Designed around workflows popularized by **LinkedIn Jobs** and **Naukri.com**, it connects **Job Seekers**, **Recruiters**, and **Administrators** with skill-match discovery, 1-click Easy Apply, job alerts, company pages, candidate talent search, interview scheduling, and two-way recruiter-candidate messaging.

---

## Core Features

### Public Job Discovery, Registration & Sign-In
- Crisp daylight split landing page with live keyword + location job search, work-mode filters, and hiring companies preview before sign-in.
- Clean **Sign In** and **Register** workflow for **Job Seekers** and **Recruiters** with `crypto.scryptSync` password hashing and per-user salts.
- Signed HMAC-SHA256 bearer session tokens held strictly in client memory.
- One-click demo access for exploring **Job Seeker**, **Recruiter**, and **Admin** portals immediately.

### Job Seeker Workspace
- **Profile Strength & Master Resume (Easy Apply)**: Track profile completeness percentage, upload a master PDF resume once, and apply to open roles in one click (`Easy Apply`) or upload a custom tailored PDF.
- **Skill Match & Gap Breakdown**: Compares profile skills against every job requirement (`Matched skills` vs `Skills to highlight`) and sorts by best match, highest salary, or newest.
- **Job Alerts & Saved Jobs**: Save custom job alerts (keyword, city, work mode, minimum salary) with live matching role counts, and bookmark positions for later.
- **Companies Directory**: Explore hiring companies, check open roles and follower counts, and follow favorite employers.
- **Stage Stepper, Interview Details & Direct Messaging**: Track applications across `Applied -> Under Review -> Shortlisted -> Interview -> Offered`, inspect scheduled interview links/times, view PDF resumes, withdraw applications, and message recruiters directly.

### Recruiter ATS Workspace
- **Publish & Manage Openings**: Create listings with department, work mode, experience level, openings, deadline, benefits, salary, and required skills; edit details or toggle `Open` / `Closed`.
- **Find Talent (Candidate Search) & Invites**: Search active candidates by skills, location, experience years, and notice period, then send direct job invitations.
- **Table & Kanban Pipeline Board**: Switch between high-density applicant tables and a 6-stage Kanban pipeline board (`Applied`, `Under Review`, `Shortlisted`, `Interview`, `Offered`, `Rejected`).
- **Interview Scheduler, Messaging & CSV Export**: Schedule Video/Phone/In-Person interviews, review PDF resumes in-browser, message candidates directly, and export applicants to CSV.
- **Company Profile**: Manage company industry, size, headquarters, website, and overview shown in the Companies directory.

### Admin Moderation Workspace
- **Hiring Pipeline Breakdown & KPIs**: Real-time summary across recruiters, job seekers, posted jobs, and hiring stages.
- **Manage Recruiters & Job Seekers**: Search and filter registered accounts, onboard recruiters, suspend or activate accounts, and remove accounts.
- **Job & Application Moderation + Activity Log**: Open, close, or remove postings, inspect PDF resumes, export application reports to CSV, and review the persistent portal activity audit log.

---

## Tech Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Lucide Icons
- **Backend**: Express 4, Node.js (`tsx` in development, native TypeScript execution in Node 22+)
- **Security**: `crypto.scryptSync` password hashing, `timingSafeEqual` verification, HMAC-SHA256 bearer tokens kept in memory, `%PDF-` magic-byte validation, and strict path confinement for uploaded files
- **Persistence**: Atomic JSON database (`data/db.json`) + disk-stored PDF resumes (`data/resumes/`)

---

## Getting Started

```bash
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

### Production Build & Start

```bash
npm run build
npm start
```

---

## Seeded Demo Accounts

All seeded demo accounts use the password `demo123` (or one-click demo buttons on the Sign-In card):

| Role | Email | Password |
| --- | --- | --- |
| Job Seeker | `seeker@careerconnect.demo` | `demo123` |
| Recruiter | `recruiter@careerconnect.demo` | `demo123` |
| Admin | `admin@careerconnect.demo` | `demo123` |
