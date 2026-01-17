from flask import Flask, render_template, request, redirect, session, flash, g
import pymysql
import os
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps

app = Flask(__name__)
app.secret_key = "employee_secret"

UPLOAD_FOLDER = "static/uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# --- DB CONNECTION MANAGEMENT ---
# 'g' object ka use karne se connection handle karna asaan ho jata hai
def get_db():
    if 'db' not in g:
        g.db = pymysql.connect(
            host="localhost",
            user="root",
            password="root",
            database="employee_db",
            cursorclass=pymysql.cursors.DictCursor
        )
    return g.db

# Request khatam hote hi connection apne aap close ho jayega
@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()

# --- LOGIN REQUIRED DECORATOR ---
def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login to access this page", "warning")
            return redirect("/")
        return f(*args, **kwargs)
    return wrap

# --- ROUTES ---

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # request.form.get() use karna safe hai
        email = request.form.get('email')
        password = request.form.get('password')

        db = get_db()
        with db.cursor() as cursor:
            cursor.execute("SELECT * FROM employees WHERE email=%s", (email,))
            user = cursor.fetchone()

        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['name'] = user['name']
            flash("Login Successful", "success")
            return redirect('/dashboard')
        
        flash("Invalid Email or Password", "danger")
        return redirect('/')
    
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        emp_id = request.form.get("emp_id")
        name = request.form.get("name")
        email = request.form.get("email")
        mobile = request.form.get("mobile")
        department = request.form.get("department")
        password = generate_password_hash(request.form.get("password"))
        image = request.files.get("image")

        # Validation
        if not mobile.isdigit() or len(mobile) != 10:
            flash("Mobile number must be exactly 10 digits", "danger")
            return redirect("/register")

        filename = "default.png"
        if image and image.filename != "":
            filename = secure_filename(image.filename)
            image.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

        try:
            db = get_db()
            with db.cursor() as cur:
                cur.execute("""
                    INSERT INTO employees (emp_id, name, email, mobile, password, department, image)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                """, (emp_id, name, email, mobile, password, department, filename))
            db.commit()
            flash("Employee Registered Successfully", "success")
            return redirect("/")
        except Exception as e:
            flash(f"Error: {str(e)}", "danger")
            return redirect("/register")

    return render_template("register.html")

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT * FROM employees")
        employees = cur.fetchall()
    return render_template("dashboard.html", employees=employees)

@app.route("/search", methods=["POST"])
@login_required
def search():
    department = request.form.get("department")
    db = get_db()
    with db.cursor() as cur:
        cur.execute("SELECT * FROM employees WHERE department=%s", (department,))
        employees = cur.fetchall()
    return render_template("dashboard.html", employees=employees)

@app.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required
def editemp(id):
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name")
        mobile = request.form.get("mobile")
        department = request.form.get("department")

        if not mobile.isdigit() or len(mobile) != 10:
            flash("Mobile number must be exactly 10 digits", "danger")
            return redirect(f"/edit/{id}")

        with db.cursor() as cur:
            cur.execute("""
                UPDATE employees SET name=%s, mobile=%s, department=%s WHERE id=%s
            """, (name, mobile, department, id))
        db.commit()
        flash("Employee Updated Successfully", "success")
        return redirect("/dashboard")

    with db.cursor() as cur:
        cur.execute("SELECT * FROM employees WHERE id=%s", (id,))
        emp = cur.fetchone()
    return render_template("editemp.html", emp=emp)

@app.route("/delete/<int:id>")
@login_required
def delete_employee(id):
    db = get_db()
    with db.cursor() as cur:
        cur.execute("DELETE FROM employees WHERE id=%s", (id,))
    db.commit()
    flash("Employee Deleted", "success")
    return redirect("/dashboard")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    app.run(debug=True)