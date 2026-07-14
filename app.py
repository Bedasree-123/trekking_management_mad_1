from datetime import date
from functools import wraps
import secrets

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)
app.config["SECRET_KEY"] = "1234"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///trekking.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_BOOT_ID"] = secrets.token_hex(16)

db = SQLAlchemy(app)


# database tables and relationships

class User(db.Model):
    user_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    username = db.Column(db.String(40), unique=True, nullable=False)
    hashed_password = db.Column(db.String(200), nullable=False)
    user_role = db.Column(db.String(20), nullable=False)  # admin, staff, user
    contact = db.Column(db.String(80))
    user_status = db.Column(db.String(20), default="active")  # active, pending, blacklisted

    booking = db.relationship("Booking", backref="user", lazy=True)

    def set_password(self, password):
        self.hashed_password = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.hashed_password, password)


class Trek(db.Model):
    trek_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    location = db.Column(db.String(120), nullable=False)
    difficulty = db.Column(db.String(20), nullable=False)
    duration_days = db.Column(db.Integer, nullable=False)
    available_slots = db.Column(db.Integer, nullable=False)
    trek_status = db.Column(db.String(20), default="Open")  # Pending, Approved, Open, Closed, Completed
    start_date = db.Column(db.String(20))
    end_date = db.Column(db.String(20))
    notes = db.Column(db.Text)

    assigned_staff_id = db.Column(db.Integer, db.ForeignKey("user.user_id"))
    staff = db.relationship("User", foreign_keys=[assigned_staff_id])

    bookings = db.relationship("Booking", backref="trek", lazy=True, cascade="all, delete")


class Booking(db.Model):
    booking_id = db.Column(db.Integer, primary_key=True)
    booking_date = db.Column(db.String(20), default=lambda: date.today().isoformat())
    booking_status = db.Column(db.String(20), default="Booked")  # Booked, Cancelled, Completed

    user_id = db.Column(db.Integer, db.ForeignKey("user.user_id"), nullable=False)
    trek_id = db.Column(db.Integer, db.ForeignKey("trek.trek_id"), nullable=False)


# helpers

def current_user():
    if "user_id" not in session:
        return None
    return User.query.get(session["user_id"])


@app.context_processor
def inject_user():
    return {"current_user": current_user()}


@app.before_request
def reset_stale_session():
    if session.get("session_boot_id") != app.config["SESSION_BOOT_ID"]:
        session.clear()


def login_required(role=None):
    def inner(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                flash("Please sign in first.", "warning")
                return redirect(url_for("login"))
            if user.user_status == "blacklisted":
                flash("This account is blocked. Please contact admin.", "danger")
                return redirect(url_for("logout"))
            if role and user.user_role != role:
                flash("You do not have access to this page.", "danger")
                return redirect(url_for("index"))
            return fn(*args, **kwargs)
        return wrapper
    return inner


def seed_data():
    db.create_all()

    if not User.query.filter_by(username="admin").first():
        admin = User(name="Admin", username="admin", user_role="admin", user_status="active", contact="admin@example.com")
        admin.set_password("admin123")
        db.session.add(admin)

    if Trek.query.count() == 0:
        treks = [
            Trek(name="Sandakphu Trail", location="Darjeeling", difficulty="Moderate",
                 duration_days=5, available_slots=12, trek_status="Open",
                 start_date="2026-07-20", end_date="2026-07-24",
                 notes="Good for first Himalayan experience."),
            Trek(name="Dzongri Trek", location="Sikkim", difficulty="Hard",
                 duration_days=6, available_slots=8, trek_status="Open",
                 start_date="2026-08-05", end_date="2026-08-10",
                 notes="Needs basic fitness and warm clothing."),
            Trek(name="Ajodhya Hills Walk", location="Purulia", difficulty="Easy",
                 duration_days=2, available_slots=20, trek_status="Open",
                 start_date="2026-07-12", end_date="2026-07-13",
                 notes="Beginner friendly weekend trek."),
        ]
        db.session.add_all(treks)

    db.session.commit()


# auth and landing pages

@app.route("/")
def index():
    if current_user():
        if current_user().user_role == "admin":
            return redirect(url_for("admin_dashboard"))
        if current_user().user_role == "staff":
            return redirect(url_for("staff_dashboard"))
        return redirect(url_for("user_dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        chosen_role = request.form.get("role")
        if chosen_role not in ["user", "staff"]:
            flash("Invalid role selected.", "danger")
            return redirect(url_for("register"))

        username = request.form["username"].strip()
        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))

        approval_state = "pending" if chosen_role == "staff" else "active"
        user = User(
            name=request.form["name"].strip(),
            username=username,
            user_role=chosen_role,
            contact=request.form.get("contact", "").strip(),
            user_status=approval_state,
        )
        user.set_password(request.form["password"])
        db.session.add(user)
        db.session.commit()

        if chosen_role == "staff":
            flash("Staff signup submitted. Wait for admin approval.", "info")
        else:
            flash("Account created. Please sign in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        session.pop("user_id", None)
        username = request.form["username"].strip()
        password = request.form["password"]

        found_user = User.query.filter_by(username=username).first()
        if not found_user or not found_user.check_password(password):
            flash("Invalid username or password.", "danger")
            return redirect(url_for("login"))

        if found_user.user_status == "pending":
            flash("Your staff account is pending admin approval.", "warning")
            return redirect(url_for("login"))

        if found_user.user_status == "blacklisted":
            flash("This account has been blacklisted.", "danger")
            return redirect(url_for("login"))

        session["user_id"] = found_user.user_id
        session["session_boot_id"] = app.config["SESSION_BOOT_ID"]
        flash("Signed in successfully.", "success")

        if found_user.user_role == "admin":
            return redirect(url_for("admin_dashboard"))
        if found_user.user_role == "staff":
            return redirect(url_for("staff_dashboard"))
        return redirect(url_for("user_dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("index"))


# admin page

@app.route("/admin")
@login_required("admin")
def admin_dashboard():
    stats = {
        "treks": Trek.query.count(),
        "users": User.query.filter_by(user_role="user").count(),
        "staff": User.query.filter_by(user_role="staff").count(),
        "bookings": Booking.query.count(),
    }
    return render_template("admin_dashboard.html", stats=stats)


@app.route("/admin/treks")
@login_required("admin")
def admin_treks():
    search_text = request.args.get("q", "").strip()
    trek_query = Trek.query
    if search_text:
        trek_query = trek_query.filter((Trek.name.contains(search_text)) | (Trek.location.contains(search_text)))
    return render_template("admin_treks.html", treks=trek_query.order_by(Trek.trek_id.desc()).all(), q=search_text)


@app.route("/admin/treks/<int:trek_id>")
@login_required("admin")
def admin_trek_detail(trek_id):
    trek = Trek.query.get_or_404(trek_id)
    participant_rows = Booking.query.filter_by(trek_id=trek.trek_id).order_by(Booking.booking_id.desc()).all()
    return render_template("admin_trek_detail.html", trek=trek, bookings=participant_rows)


@app.route("/admin/treks/new", methods=["GET", "POST"])
@login_required("admin")
def create_trek():
    if request.method == "POST":
        trek = Trek(
            name=request.form["name"],
            location=request.form["location"],
            difficulty=request.form["difficulty"],
            duration_days=int(request.form["duration_days"]),
            available_slots=int(request.form["available_slots"]),
            trek_status=request.form.get("trek_status") or request.form.get("status"),
            start_date=request.form.get("start_date"),
            end_date=request.form.get("end_date"),
            notes=request.form.get("notes"),
            assigned_staff_id=request.form.get("assigned_staff_id") or None,
        )
        sync_trek_status_with_slots(trek)
        db.session.add(trek)
        db.session.commit()
        flash("Trek created.", "success")
        return redirect(url_for("admin_treks"))

    staff_list = User.query.filter_by(user_role="staff", user_status="active").all()
    return render_template("trek_form.html", trek=None, staff_list=staff_list)


@app.route("/admin/treks/<int:trek_id>/edit", methods=["GET", "POST"])
@login_required("admin")
def edit_trek(trek_id):
    trek = Trek.query.get_or_404(trek_id)

    if request.method == "POST":
        trek.name = request.form["name"]
        trek.location = request.form["location"]
        trek.difficulty = request.form["difficulty"]
        trek.duration_days = int(request.form["duration_days"])
        trek.available_slots = int(request.form["available_slots"])
        trek.trek_status = request.form.get("trek_status") or request.form.get("status")
        trek.start_date = request.form.get("start_date")
        trek.end_date = request.form.get("end_date")
        trek.notes = request.form.get("notes")
        trek.assigned_staff_id = request.form.get("assigned_staff_id") or None
        sync_trek_status_with_slots(trek)

        db.session.commit()
        flash("Trek updated.", "success")
        return redirect(url_for("admin_treks"))

    staff_list = User.query.filter_by(user_role="staff", user_status="active").all()
    return render_template("trek_form.html", trek=trek, staff_list=staff_list)


@app.route("/admin/treks/<int:trek_id>/delete", methods=["POST"])
@login_required("admin")
def delete_trek(trek_id):
    trek = Trek.query.get_or_404(trek_id)
    db.session.delete(trek)
    db.session.commit()
    flash("Trek deleted.", "info")
    return redirect(url_for("admin_treks"))


@app.route("/admin/people")
@login_required("admin")
def admin_people():
    search_text = request.args.get("q", "").strip()
    people_query = User.query.filter(User.user_role != "admin")
    if search_text:
        people_query = people_query.filter((User.name.contains(search_text)) | (User.username.contains(search_text)) | (User.user_id == int(search_text) if search_text.isdigit() else False))
    return render_template("admin_people.html", people=people_query.order_by(User.user_role, User.name).all(), q=search_text)


@app.route("/admin/users/<int:user_id>/status/<new_status>", methods=["POST"])
@login_required("admin")
def change_user_status(user_id, new_status):
    target_user = User.query.get_or_404(user_id)
    if target_user.user_role == "admin":
        flash("Admin status cannot be changed.", "danger")
        return redirect(url_for("admin_people"))
    if new_status not in ["active", "pending", "blacklisted"]:
        flash("Invalid status.", "danger")
        return redirect(url_for("admin_people"))

    target_user.user_status = new_status
    db.session.commit()
    flash("User status updated.", "success")
    return redirect(url_for("admin_people"))


@app.route("/admin/bookings")
@login_required("admin")
def admin_bookings():
    all_bookings = Booking.query.order_by(Booking.booking_id.desc()).all()
    return render_template("bookings.html", bookings=all_bookings, heading="All Bookings")


def sync_booking_slots(booking_row, new_status):
    previous_status = booking_row.booking_status
    if previous_status == "Booked" and new_status != "Booked":
        booking_row.trek.available_slots += 1
    elif previous_status != "Booked" and new_status == "Booked":
        if booking_row.trek.available_slots <= 0:
            return False
        booking_row.trek.available_slots -= 1

    booking_row.booking_status = new_status
    return True


def sync_trek_status_with_slots(trek):
    if trek.available_slots <= 0:
        trek.trek_status = "Closed"


# staff page

@app.route("/staff")
@login_required("staff")
def staff_dashboard():
    staff_user = current_user()
    treks = Trek.query.filter_by(assigned_staff_id=staff_user.user_id).all()
    return render_template("staff_dashboard.html", treks=treks)


@app.route("/staff/trek/<int:trek_id>", methods=["GET", "POST"])
@login_required("staff")
def staff_manage_trek(trek_id):
    staff_user = current_user()
    trek = Trek.query.get_or_404(trek_id)

    if trek.assigned_staff_id != staff_user.user_id:
        flash("Only assigned staff can manage this trek.", "danger")
        return redirect(url_for("staff_dashboard"))

    if request.method == "POST":
        trek.available_slots = int(request.form["available_slots"])
        trek.trek_status = request.form.get("trek_status") or request.form.get("status")
        sync_trek_status_with_slots(trek)
        db.session.commit()
        flash("Trek details updated.", "success")
        return redirect(url_for("staff_manage_trek", trek_id=trek.trek_id))

    participant_rows = Booking.query.filter_by(trek_id=trek.trek_id).all()
    return render_template("staff_trek_detail.html", trek=trek, bookings=participant_rows)


@app.route("/staff/booking/<int:booking_id>/<new_status>", methods=["POST"])
@login_required("staff")
def staff_booking_status(booking_id, new_status):
    booking_row = Booking.query.get_or_404(booking_id)
    staff_user = current_user()

    if booking_row.trek.assigned_staff_id != staff_user.user_id:
        flash("Not allowed.", "danger")
        return redirect(url_for("staff_dashboard"))

    if new_status not in ["Booked", "Cancelled", "Completed"]:
        flash("Invalid booking status.", "danger")
        return redirect(url_for("staff_manage_trek", trek_id=booking_row.trek.trek_id))

    if not sync_booking_slots(booking_row, new_status):
        flash("No slots left for this trek.", "danger")
        return redirect(url_for("staff_manage_trek", trek_id=booking_row.trek.trek_id))

    db.session.commit()
    flash("Booking status changed.", "success")
    return redirect(url_for("staff_manage_trek", trek_id=booking_row.trek.trek_id))


# user page

@app.route("/user")
@login_required("user")
def user_dashboard():
    picked_difficulty = request.args.get("difficulty", "")
    picked_location = request.args.get("location", "").strip()

    open_trek_query = Trek.query.filter_by(trek_status="Open")
    if picked_difficulty:
        open_trek_query = open_trek_query.filter_by(difficulty=picked_difficulty)
    if picked_location:
        open_trek_query = open_trek_query.filter(Trek.location.contains(picked_location))

    my_bookings = Booking.query.filter_by(user_id=current_user().user_id).order_by(Booking.booking_id.desc()).all()
    return render_template("user_dashboard.html", treks=open_trek_query.all(), bookings=my_bookings,
                           difficulty=picked_difficulty, location=picked_location)


@app.route("/user/trek/<int:trek_id>")
@login_required("user")
def user_trek_detail(trek_id):
    trek = Trek.query.get_or_404(trek_id)
    return render_template("user_trek_detail.html", trek=trek)


@app.route("/user/book/<int:trek_id>", methods=["POST"])
@login_required("user")
def book_trek(trek_id):
    chosen_trek = Trek.query.get_or_404(trek_id)

    if chosen_trek.trek_status != "Open":
        flash("This trek is not open for booking.", "danger")
        return redirect(url_for("user_dashboard"))

    if chosen_trek.available_slots <= 0:
        flash("No slots left for this trek.", "danger")
        return redirect(url_for("user_dashboard"))

    same_booking = Booking.query.filter_by(user_id=current_user().user_id, trek_id=chosen_trek.trek_id, booking_status="Booked").first()
    if same_booking:
        flash("You already have an active booking for this trek.", "warning")
        return redirect(url_for("user_dashboard"))

    new_booking = Booking(user_id=current_user().user_id, trek_id=chosen_trek.trek_id)
    db.session.add(new_booking)
    chosen_trek.available_slots -= 1
    sync_trek_status_with_slots(chosen_trek)
    db.session.commit()

    flash("Trek booked successfully.", "success")
    return redirect(url_for("user_dashboard"))


@app.route("/user/cancel/<int:booking_id>", methods=["POST"])
@login_required("user")
def cancel_booking(booking_id):
    booking_row = Booking.query.get_or_404(booking_id)
    if booking_row.user_id != current_user().user_id:
        flash("Not allowed.", "danger")
        return redirect(url_for("user_dashboard"))

    if booking_row.booking_status != "Booked":
        flash("This booking is already cancelled.", "warning")
        return redirect(url_for("user_dashboard"))

    if not sync_booking_slots(booking_row, "Cancelled"):
        flash("No slots update was possible.", "danger")
        return redirect(url_for("user_dashboard"))

    sync_trek_status_with_slots(booking_row.trek)

    db.session.commit()
    flash("Booking cancelled.", "info")
    return redirect(url_for("user_dashboard"))


@app.route("/user/profile", methods=["GET", "POST"])
@login_required("user")
def profile():
    user = current_user()
    if request.method == "POST":
        user.name = request.form["name"].strip()
        user.contact = request.form.get("contact", "").strip()
        db.session.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)


# json endpoint

@app.route("/api/treks")
def api_treks():
    all_treks = Trek.query.all()
    return jsonify([
        {
            "id": trek_row.trek_id,
            "name": trek_row.name,
            "location": trek_row.location,
            "difficulty": trek_row.difficulty,
            "slots": trek_row.available_slots,
            "trek_status": trek_row.trek_status,
        }
        for trek_row in all_treks
    ])


if __name__ == "__main__":
    with app.app_context():
        seed_data()
    app.run(debug=True)
