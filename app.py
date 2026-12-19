import os, re, uuid, sqlite3, secrets, json
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort, make_response
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

BASE = Path(__file__).resolve().parent
UPLOAD_ROOT = BASE / "uploads"
RESUME_DIR = UPLOAD_ROOT / "resumes"
PHOTO_DIR = UPLOAD_ROOT / "photos"
DB_PATH = BASE / "resume_analyzer.db"
ALLOWED_RESUMES = {"pdf", "docx"}
ALLOWED_PHOTOS = {"png", "jpg", "jpeg", "webp"}
MAX_TEXT_CHARS = 120_000

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "replace-this-secret-before-deployment-" + secrets.token_hex(16))
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

SKILL_BANK = [
    "python","java","javascript","typescript","c++","c#","go","golang","ruby","php","swift","kotlin","r",
    "sql","mysql","postgresql","mongodb","redis","html","css","react","angular","vue","node.js","flask",
    "django","fastapi","spring boot"," .net","aws","azure","gcp","docker","kubernetes","git","linux",
    "machine learning","deep learning","nlp","tensorflow","pytorch","scikit-learn","pandas","numpy",
    "power bi","tableau","excel","figma","rest api","graphql","microservices","data structures",
    "algorithms","communication","leadership","agile","project management","cybersecurity"
]
EDU_TERMS = ["phd","doctorate","master","m.tech","m.e.","mba","bachelor","b.tech","b.e.","b.sc","bca","mca","diploma","associate"]
CERT_TERMS = ["aws certified","azure certification","google cloud certified","pmp","scrum master","cissp","comptia","cka","ckad","oracle certified","certified"]
EXPERIENCE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*\+?\s*(?:years?|yrs?)", re.I)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS jobs(
          id INTEGER PRIMARY KEY, role TEXT NOT NULL, technical_skills TEXT, languages TEXT, education TEXT,
          experience REAL DEFAULT 0, certifications TEXT, projects TEXT, additional TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS candidates(
          id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, education TEXT, skills TEXT, languages TEXT,
          projects TEXT, experience REAL DEFAULT 0, certifications TEXT, extracted_text TEXT,
          resume_file TEXT NOT NULL, resume_original TEXT NOT NULL, photo_file TEXT,
          job_id INTEGER, score REAL DEFAULT 0, breakdown TEXT, matches TEXT, missing TEXT,
          strengths TEXT, weaknesses TEXT, analysis TEXT, improvements TEXT,
          status TEXT DEFAULT 'Needs Review', uploaded_at TEXT NOT NULL,
          FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE SET NULL
        );
        """)
        if not con.execute("SELECT id FROM users LIMIT 1").fetchone():
            username = os.environ.get("ADMIN_USERNAME", "admin")
            password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
            con.execute("INSERT INTO users(username,password_hash) VALUES(?,?)", (username, generate_password_hash(password)))

def logged_in(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def protect_post():
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        if not token or not secrets.compare_digest(token, session.get("_csrf", "")):
            abort(400, "Invalid or missing security token.")

def allowed(filename, types):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in types

def extract_text(path):
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(str(path))
            return "\n".join((page.extract_text() or "") for page in reader.pages)[:MAX_TEXT_CHARS]
        except Exception as e:
            raise ValueError("Could not read this PDF. If it is scanned, run OCR first.") from e
    if suffix == ".docx":
        try:
            from docx import Document
            doc = Document(str(path))
            chunks = [p.text for p in doc.paragraphs]
            for table in doc.tables:
                for row in table.rows:
                    chunks.append(" | ".join(c.text for c in row.cells))
            return "\n".join(chunks)[:MAX_TEXT_CHARS]
        except Exception as e:
            raise ValueError("Could not read this DOCX file.") from e
    raise ValueError("Only PDF and DOCX resumes are supported.")

def unique_terms(text, bank):
    low = text.lower()
    found = []
    for term in bank:
        term = term.strip()
        if term and re.search(r"(?<![a-z0-9+#.])" + re.escape(term.lower()) + r"(?![a-z0-9+#.])", low):
            found.append(term)
    return found

def extract_candidate(text, filename):
    email = re.search(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", text, re.I)
    phone = re.search(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)", text)
    lines = [re.sub(r"\s+", " ", x).strip(" -|") for x in text.splitlines() if x.strip()]
    name = ""
    for line in lines[:12]:
        if len(line) <= 55 and len(line.split()) in (2,3,4) and not re.search(r"@|https?://|\d{3}", line, re.I):
            if not any(k in line.lower() for k in ["resume","curriculum vitae","profile","objective","phone","email"]):
                name = line
                break
    if not name:
        name = Path(filename).stem.replace("_", " ").replace("-", " ").title()
    edu = unique_terms(text, EDU_TERMS)
    skills = unique_terms(text, SKILL_BANK)
    certs = unique_terms(text, CERT_TERMS)
    years = [float(x) for x in EXPERIENCE_RE.findall(text)]
    experience = max(years) if years else 0.0
    project_section = re.search(r"(?:projects?|key projects?)(.*?)(?:education|experience|certifications?|skills|$)", text, re.I | re.S)
    projects = project_section.group(1).strip()[:1800] if project_section else ""
    return {
        "name": name, "email": email.group(0) if email else "",
        "phone": re.sub(r"\s+", " ", phone.group(0)).strip() if phone else "",
        "education": ", ".join(edu), "skills": skills, "certifications": certs,
        "experience": experience, "projects": projects
    }

def tokenize(text):
    return set(re.findall(r"[a-zA-Z][a-zA-Z0-9+#.]{1,}", (text or "").lower()))

def similarity(a, b):
    # Transparent token Jaccard similarity; no external API or model call.
    aa, bb = tokenize(a), tokenize(b)
    if not aa or not bb: return 0.0
    return len(aa & bb) / len(aa | bb)

def score_candidate(c, job):
    categories = {
        "Technical skills": (30, c["skills"], job["technical_skills"]),
        "Programming languages": (0, c["languages"], job["languages"]),
        "Education": (20, c["education"], job["education"]),
        "Experience": (20, str(c["experience"]), str(job["experience"])),
        "Projects": (15, c["projects"], job["projects"]),
        "Certifications": (10, c["certifications"], job["certifications"]),
        "Additional requirements": (5, c["extracted_text"], job["additional"])
    }
    # Language requirements share the technical-skills allocation so the total remains 100.
    weights = {"Technical skills": 30, "Programming languages": 0, "Education":20,
               "Experience":20, "Projects":15, "Certifications":10, "Additional requirements":5}
    req_skills = [x.strip().lower() for x in (job["technical_skills"] or "").split(",") if x.strip()]
    req_langs = [x.strip().lower() for x in (job["languages"] or "").split(",") if x.strip()]
    found_skills = [x for x in req_skills if x in (c["skills"] or []) or x in (c["extracted_text"] or "").lower()]
    found_langs = [x for x in req_langs if x in (c["extracted_text"] or "").lower()]
    matched = found_skills + found_langs
    missing = [x for x in req_skills + req_langs if x not in matched]
    skill_req = req_skills + req_langs
    skill_ratio = len(matched) / len(skill_req) if skill_req else (1.0 if c["skills"] else 0.0)
    edu_ratio = similarity(c["education"], job["education"]) if job["education"] else (1.0 if c["education"] else 0.0)
    exp_req = float(job["experience"] or 0)
    exp_ratio = min(float(c["experience"]) / exp_req, 1.0) if exp_req > 0 else 1.0
    proj_ratio = similarity(c["projects"], job["projects"]) if job["projects"] else (1.0 if c["projects"] else 0.0)
    cert_ratio = similarity(c["certifications"], job["certifications"]) if job["certifications"] else (1.0 if c["certifications"] else 0.0)
    add_ratio = similarity(c["extracted_text"], job["additional"]) if job["additional"] else 1.0
    breakdown = {
      "Technical skills": round(skill_ratio*30,1), "Education":round(edu_ratio*20,1),
      "Experience":round(exp_ratio*20,1), "Projects":round(proj_ratio*15,1),
      "Certifications":round(cert_ratio*10,1), "Additional requirements":round(add_ratio*5,1)
    }
    score = round(sum(breakdown.values()), 1)
    strengths = []
    weaknesses = []
    if found_skills: strengths.append("Relevant skills found: " + ", ".join(found_skills))
    if c["experience"] >= exp_req: strengths.append("Meets the stated experience threshold.")
    elif exp_req: weaknesses.append(f"Experience listed ({c['experience']:g} years) is below the requested {exp_req:g} years.")
    if missing: weaknesses.append("Missing or unverified skills: " + ", ".join(missing))
    if not c["education"]: weaknesses.append("Education details were not confidently extracted.")
    if not c["projects"]: weaknesses.append("Project details were not confidently extracted.")
    if not strengths: strengths.append("No strong evidence could be confirmed from the extracted text.")
    if not weaknesses: weaknesses.append("No major gaps were identified against the supplied requirements.")
    improvements = []
    if missing: improvements.append("Add evidence of relevant skills only where genuinely held: " + ", ".join(missing))
    if not c["projects"]: improvements.append("Include concise project descriptions, technologies, and measurable outcomes.")
    if not c["certifications"] and job["certifications"]: improvements.append("List relevant certifications, if earned.")
    if not improvements: improvements.append("Make role-relevant achievements and measurable outcomes easy to locate.")
    status = "Highly Recommended" if score >= 80 else "Recommended" if score >= 60 else "Needs Review" if score >= 40 else "Low Match"
    analysis = f"Rule-based comparison against '{job['role']}'. The score reflects evidence found in the parsed resume and the requirements entered by HR. Missing information is treated as unverified, not proof that the candidate lacks the capability. Human review is required."
    return score, breakdown, matched, missing, strengths, weaknesses, analysis, improvements, status

def candidate_dict(row):
    d = dict(row)
    for k in ["skills","languages","certifications"]:
        try: d[k] = json.loads(d.get(k) or "[]")
        except: d[k] = []
    for k in ["breakdown","matches","missing","strengths","weaknesses","improvements"]:
        try: d[k] = json.loads(d.get(k) or "{}")
        except: d[k] = {}
    return d

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (request.form.get("username",""),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password","")):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["_csrf"] = secrets.token_urlsafe(32)
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@logged_in
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@logged_in
def dashboard():
    with db() as con:
        total = con.execute("SELECT COUNT(*) n FROM candidates").fetchone()["n"]
        shortlisted = con.execute("SELECT COUNT(*) n FROM candidates WHERE status='Shortlisted'").fetchone()["n"]
        rejected = con.execute("SELECT COUNT(*) n FROM candidates WHERE status='Rejected'").fetchone()["n"]
        avg = con.execute("SELECT AVG(score) n FROM candidates").fetchone()["n"] or 0
        recent = con.execute("""SELECT c.*, j.role FROM candidates c LEFT JOIN jobs j ON j.id=c.job_id ORDER BY c.uploaded_at DESC LIMIT 6""").fetchall()
        jobs = con.execute("SELECT COUNT(*) n FROM jobs").fetchone()["n"]
        total_candidates = total
    return render_template("dashboard.html", total=total, total_candidates=total_candidates, shortlisted=shortlisted,
                           rejected=rejected, avg=round(avg,1), recent=recent, jobs=jobs)

@app.route("/jobs", methods=["GET","POST"])
@logged_in
def jobs():
    if request.method == "POST":
        role = request.form.get("role","").strip()
        if not role:
            flash("Job role is required.", "error")
        else:
            with db() as con:
                con.execute("""INSERT INTO jobs(role,technical_skills,languages,education,experience,certifications,projects,additional,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)""", (role, request.form.get("technical_skills",""), request.form.get("languages",""),
                request.form.get("education",""), float(request.form.get("experience") or 0), request.form.get("certifications",""),
                request.form.get("projects",""), request.form.get("additional",""), datetime.utcnow().isoformat()))
            flash("Job requirements saved.", "success")
        return redirect(url_for("jobs"))
    with db() as con:
        rows = con.execute("SELECT * FROM jobs ORDER BY id DESC").fetchall()
    return render_template("jobs.html", jobs=rows)

@app.route("/upload", methods=["GET","POST"])
@logged_in
def upload():
    if request.method == "POST":
        files_in = request.files.getlist("resumes")
        job_id = request.form.get("job_id") or None
        if not files_in or not any(f.filename for f in files_in):
            flash("Choose at least one PDF or DOCX resume.", "error")
            return redirect(url_for("upload"))
        inserted, errors = 0, []
        for f in files_in:
            if not f.filename: continue
            original = secure_filename(f.filename)
            if not allowed(original, ALLOWED_RESUMES):
                errors.append(f"{original}: unsupported format"); continue
            stored = uuid.uuid4().hex + "." + original.rsplit(".",1)[1].lower()
            path = RESUME_DIR / stored
            f.save(path)
            try:
                text = extract_text(path)
                if not text.strip(): raise ValueError("No selectable text found. Scanned PDFs need OCR.")
                data = extract_candidate(text, original)
                photo_name = None
                photo = request.files.get("photo")
                if photo and photo.filename and inserted == 0:
                    if allowed(photo.filename, ALLOWED_PHOTOS):
                        photo_name = uuid.uuid4().hex + "." + photo.filename.rsplit(".",1)[1].lower()
                        photo.save(PHOTO_DIR / photo_name)
                score, breakdown, matches, missing, strengths, weaknesses, analysis, improvements, status = (0,{},[],[],[],[], "",[], "Needs Review")
                job = None
                if job_id:
                    with db() as con: job = con.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
                if job:
                    score, breakdown, matches, missing, strengths, weaknesses, analysis, improvements, status = score_candidate({**data,"extracted_text":text,"languages":[]}, dict(job))
                with db() as con:
                    con.execute("""INSERT INTO candidates(name,email,phone,education,skills,languages,projects,experience,certifications,extracted_text,
                    resume_file,resume_original,photo_file,job_id,score,breakdown,matches,missing,strengths,weaknesses,analysis,improvements,status,uploaded_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (data["name"],data["email"],data["phone"],data["education"],json.dumps(data["skills"]),json.dumps([]),data["projects"],
                    data["experience"],json.dumps(data["certifications"]),text,stored,original,photo_name,job_id,score,json.dumps(breakdown),
                    json.dumps(matches),json.dumps(missing),json.dumps(strengths),json.dumps(weaknesses),analysis,json.dumps(improvements),status,datetime.utcnow().isoformat()))
                inserted += 1
            except Exception as e:
                path.unlink(missing_ok=True)
                errors.append(f"{original}: {str(e)}")
        if inserted: flash(f"Successfully processed {inserted} resume(s).", "success")
        for e in errors: flash(e, "error")
        return redirect(url_for("candidates"))
    with db() as con: jobs_list = con.execute("SELECT * FROM jobs ORDER BY id DESC").fetchall()
    return render_template("upload.html", jobs=jobs_list)

@app.route("/candidates")
@logged_in
def candidates():
    q = request.args.get("q","").strip()
    status = request.args.get("status","")
    job_id = request.args.get("job_id","")
    minimum = request.args.get("min","")
    skill = request.args.get("skill","").strip().lower()
    sql = "SELECT c.*, j.role FROM candidates c LEFT JOIN jobs j ON j.id=c.job_id WHERE 1=1"
    args = []
    if q: sql += " AND (c.name LIKE ? OR c.email LIKE ?)"; args += [f"%{q}%",f"%{q}%"]
    if status: sql += " AND c.status=?"; args.append(status)
    if job_id: sql += " AND c.job_id=?"; args.append(job_id)
    if minimum:
        try: sql += " AND c.score>=?"; args.append(float(minimum))
        except: pass
    if skill: sql += " AND lower(c.skills) LIKE ?"; args.append(f"%{skill}%")
    sql += " ORDER BY c.score DESC, c.uploaded_at DESC"
    with db() as con:
        rows = con.execute(sql,args).fetchall()
        jobs_list = con.execute("SELECT * FROM jobs ORDER BY role").fetchall()
    return render_template("candidates.html", candidates=[candidate_dict(x) for x in rows], jobs=jobs_list,
                           filters={"q":q,"status":status,"job_id":job_id,"min":minimum,"skill":skill})

@app.route("/candidate/<int:candidate_id>")
@logged_in
def candidate(candidate_id):
    with db() as con:
        row = con.execute("""SELECT c.*, j.role FROM candidates c LEFT JOIN jobs j ON j.id=c.job_id WHERE c.id=?""",(candidate_id,)).fetchone()
    if not row: abort(404)
    return render_template("candidate.html", c=candidate_dict(row))

@app.route("/candidate/<int:candidate_id>/status", methods=["POST"])
@logged_in
def update_status(candidate_id):
    status = request.form.get("status")
    if status not in {"Shortlisted","Rejected","Needs Review","Highly Recommended","Recommended","Low Match"}: abort(400)
    with db() as con: con.execute("UPDATE candidates SET status=? WHERE id=?", (status,candidate_id))
    flash("Candidate decision updated.", "success")
    return redirect(request.referrer or url_for("candidate",candidate_id=candidate_id))

@app.route("/candidate/<int:candidate_id>/reanalyze", methods=["POST"])
@logged_in
def reanalyze(candidate_id):
    with db() as con:
        row = con.execute("SELECT * FROM candidates WHERE id=?", (candidate_id,)).fetchone()
        job = con.execute("SELECT * FROM jobs WHERE id=?", (row["job_id"],)).fetchone() if row and row["job_id"] else None
    if not row or not job:
        flash("Assign a job requirement before analysis.", "error")
        return redirect(url_for("candidate",candidate_id=candidate_id))
    data = {"skills":json.loads(row["skills"] or "[]"),"languages":[],"education":row["education"],"experience":row["experience"],
            "projects":row["projects"],"certifications":json.loads(row["certifications"] or "[]"),"extracted_text":row["extracted_text"]}
    score, breakdown, matches, missing, strengths, weaknesses, analysis, improvements, status = score_candidate(data,dict(job))
    with db() as con:
        con.execute("""UPDATE candidates SET score=?,breakdown=?,matches=?,missing=?,strengths=?,weaknesses=?,analysis=?,improvements=?,status=? WHERE id=?""",
        (score,json.dumps(breakdown),json.dumps(matches),json.dumps(missing),json.dumps(strengths),json.dumps(weaknesses),analysis,json.dumps(improvements),status,candidate_id))
    flash("Analysis refreshed. Review the evidence before making a decision.", "success")
    return redirect(url_for("candidate",candidate_id=candidate_id))

@app.route("/compare")
@logged_in
def compare():
    ids = request.args.getlist("id")
    if not ids: return render_template("compare.html", candidates=[])
    placeholders = ",".join("?" for _ in ids[:4])
    with db() as con:
        rows = con.execute(f"SELECT c.*, j.role FROM candidates c LEFT JOIN jobs j ON j.id=c.job_id WHERE c.id IN ({placeholders})", ids[:4]).fetchall()
    return render_template("compare.html", candidates=[candidate_dict(x) for x in rows])

@app.route("/download/resume/<int:candidate_id>")
@logged_in
def download_resume(candidate_id):
    with db() as con: row = con.execute("SELECT resume_file,resume_original FROM candidates WHERE id=?", (candidate_id,)).fetchone()
    if not row: abort(404)
    return send_from_directory(RESUME_DIR, row["resume_file"], as_attachment=True, download_name=row["resume_original"])

@app.route("/download/report/<int:candidate_id>")
@logged_in
def download_report(candidate_id):
    with db() as con:
        row = con.execute("SELECT c.*, j.role FROM candidates c LEFT JOIN jobs j ON j.id=c.job_id WHERE c.id=?", (candidate_id,)).fetchone()
    if not row: abort(404)
    c = candidate_dict(row)
    lines = [f"Candidate analysis: {c['name']}", f"Role: {c.get('role') or 'Not assigned'}", f"Match score: {c['score']}%",
             f"Human decision/status: {c['status']}", "", "SCORE BREAKDOWN"]
    lines += [f"- {k}: {v} / { {'Technical skills':30,'Education':20,'Experience':20,'Projects':15,'Certifications':10,'Additional requirements':5}.get(k,0)}" for k,v in c["breakdown"].items()]
    for title,key in [("MATCHING SKILLS","matches"),("MISSING / UNVERIFIED SKILLS","missing"),("STRENGTHS","strengths"),("WEAKNESSES","weaknesses"),("RECOMMENDED IMPROVEMENTS","improvements")]:
        lines += ["",title] + [f"- {x}" for x in c[key]]
    lines += ["", "AI ANALYSIS", c["analysis"], "", "Note: automated text extraction and matching can be incomplete. Human review is required."]
    response = make_response("\n".join(lines))
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="candidate-{candidate_id}-analysis.txt"'
    return response

@app.route("/photo/<filename>")
@logged_in
def photo(filename):
    if ".." in filename or "/" in filename: abort(404)
    return send_from_directory(PHOTO_DIR, filename)

@app.errorhandler(RequestEntityTooLarge)
def too_large(e):
    flash("Upload exceeds the 20 MB request limit.", "error")
    return redirect(url_for("upload"))

@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message=getattr(e,"description","Bad request")), 400

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="The requested page or record was not found."), 404

init_db()
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
