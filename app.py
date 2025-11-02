import os
from flask import Flask, render_template, redirect, url_for, flash, request, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, logout_user, current_user, login_required
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, DecimalField, TextAreaField
from wtforms.validators import DataRequired, Length, EqualTo, ValidationError, NumberRange, Email
from cryptography.fernet import Fernet
from flask_wtf.file import FileField, FileAllowed
from werkzeug.utils import secure_filename
from datetime import timedelta, datetime

# --- Configuration ---
basedir = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__)
# Feature: Session Management (CSRF Protection)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'a_very_secret_key_that_you_should_change_923847')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'verifund.db')
app.config['UPLOAD_FOLDER'] = os.path.join(basedir, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024 # 2MB Max file size
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# --- Session Management (Test #5: Session Expiry) ---
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=5)

@app.before_request
def before_request():
    """Reset session timer on each request."""
    session.permanent = True
    app.permanent_session_lifetime = timedelta(minutes=5)
    session.modified = True

# --- Initialize Extensions ---
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
# Feature: Session Management (Test #4: Unauthorized Access)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

# --- Encryption Setup (Test #18) ---
KEY_FILE = 'secret.key'

def load_or_generate_key():
    """Loads the secret key from KEY_FILE or generates a new one."""
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, 'wb') as f: f.write(key)
    else:
        with open(KEY_FILE, 'rb') as f: key = f.read()
    return key

key = load_or_generate_key()
cipher_suite = Fernet(key)

# --- File Upload Validation (Test #8) ---
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'txt'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- Database Models ---

@login_manager.user_loader
def load_user(user_id):
    """Required by Flask-Login to load the current user from the session."""
    return User.query.get(int(user_id))

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    # Feature: Store hashed passwords (bcrypt) (Test #7)
    password_hash = db.Column(db.String(60), nullable=False)
    
    # Feature: Login Attempt Lockout (Test #16)
    failed_login_attempts = db.Column(db.Integer, default=0)
    lockout_until = db.Column(db.DateTime, nullable=True)
    
    loans_requested = db.relationship('LoanRequest', foreign_keys='LoanRequest.borrower_id', backref='borrower', lazy=True)
    loans_funded = db.relationship('LoanRequest', foreign_keys='LoanRequest.lender_id', backref='lender', lazy=True)

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)
    
    def is_locked(self):
        """Check if the account is currently locked."""
        return self.lockout_until and self.lockout_until > datetime.utcnow()

class LoanRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    amount = db.Column(db.Float, nullable=False)
    
    # Feature: Encryption / Decryption Option (Test #18)
    reason_encrypted = db.Column(db.LargeBinary, nullable=False) 
    
    document_filename = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='Pending') # Pending, Funded
    borrower_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    lender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

class AuditLog(db.Model):
    # Feature: Audit / Activity Logs
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(200), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

# --- Forms (using Flask-WTF) ---

class RegistrationForm(FlaskForm):
    # Feature: User Registration & Login
    username = StringField('Username', 
                           validators=[DataRequired(), Length(min=4, max=20)])
    email = StringField('Email', 
                        validators=[DataRequired(), Email()]) # Test #15
    # Feature: Password Validation
    password = PasswordField('Password', 
                             validators=[DataRequired(), Length(min=8)]) # Test #2
    # Test #13: Password Match Check
    confirm_password = PasswordField('Confirm Password', 
                                     validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Sign Up')

    # Test #11: Duplicate User Registration
    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('That username is already taken. Please choose another.')
        
    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('That email is already in use. Please choose another.')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()]) # Test #1
    password = PasswordField('Password', validators=[DataRequired()]) # Test #1
    submit = SubmitField('Login')

class LoanRequestForm(FlaskForm):
    # Feature: Input Forms
    # Test #12: Number Field Validation
    amount = DecimalField('Amount', 
                          validators=[DataRequired(), NumberRange(min=10.00, max=10000.00)],
                          places=2) 
    # Test #3 & #10: Special Char & Length Validation
    reason = TextAreaField('Reason for Loan', 
                           validators=[DataRequired(), Length(min=10, max=500)])
    # Feature: File Upload Validation
    document = FileField('Supporting Document (Optional)', 
                         validators=[FileAllowed(ALLOWED_EXTENSIONS, 'PDF, PNG, JPG, or TXT only!')]) # Test #8
    submit = SubmitField('Submit Request')

class UpdateProfileForm(FlaskForm):
    # Feature: Profile Update Page
    username = StringField('Username', 
                           validators=[DataRequired(), Length(min=4, max=20)])
    email = StringField('Email', 
                        validators=[DataRequired(), Email()]) # Test #15
    submit = SubmitField('Update Profile')

    def validate_username(self, username):
        if username.data != current_user.username:
            user = User.query.filter_by(username=username.data).first()
            if user:
                raise ValidationError('That username is already taken.')

    def validate_email(self, email):
        if email.data != current_user.email:
            user = User.query.filter_by(email=email.data).first()
            if user:
                raise ValidationError('That email is already in use.')

# --- Helper Function ---
def log_action(action, user_id):
    """Helper function to create and commit an audit log entry."""
    try:
        log_entry = AuditLog(action=action, user_id=user_id)
        db.session.add(log_entry)
        db.session.commit()
    except Exception as e:
        app.logger.error(f"Failed to log action '{action}' for user {user_id}: {e}")
        db.session.rollback()

# --- Routes (Views) ---

@app.route('/')
@app.route('/home')
def home():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('home.html', title='Welcome to VeriFund')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data) # Hash the password
        db.session.add(user)
        db.session.commit()
        
        log_action(f"User registered: {user.username}", user.id)

        flash('Your account has been created! You can now log in.', 'success')
        return redirect(url_for('login'))
    # Test #2, #11, #13, #15, #20 are handled by form.validate_on_submit()
    return render_template('register.html', title='Register', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
        
    form = LoginForm()
    if form.validate_on_submit():
        # Test #1 (SQL Injection) is mitigated by the ORM's parameterized queries.
        user = User.query.filter_by(username=form.username.data).first()

        # Test #16: Login Attempt Lockout
        if user and user.is_locked():
            flash(f"Account locked. Try again after {user.lockout_until.strftime('%Y-%m-%d %H:%M:%S')} UTC.", 'danger')
            return render_template('login.html', title='Login', form=form)

        if user and user.check_password(form.password.data):
            login_user(user)
            user.failed_login_attempts = 0 # Reset counter
            user.lockout_until = None
            db.session.commit()
            
            log_action("User logged in", user.id)

            flash('Login successful!', 'success')
            next_page = request.args.get('next')
            # Mitigate Open Redirect vulnerability
            if next_page and not (next_page.startswith('/') or next_page.startswith(request.host_url)):
                next_page = None
            return redirect(next_page) if next_page else redirect(url_for('dashboard'))
        else:
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5: # 5 failed logins
                    user.lockout_until = datetime.utcnow() + timedelta(minutes=15)
                    flash('Account locked for 15 minutes due to too many failed attempts.', 'danger')
                else:
                    flash('Login unsuccessful. Please check username and password.', 'danger')
                db.session.commit()
            else:
                # Test #9: Error Message Leakage (Generic message)
                flash('Login unsuccessful. Please check username and password.', 'danger')
            
    return render_template('login.html', title='Login', form=form)

@app.route("/logout")
def logout():
    if current_user.is_authenticated:
        log_action("User logged out", current_user.id)
        
    logout_user() # Test #6: Logout Functionality
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required # Test #4: Unauthorized Access
def dashboard():
    form = LoanRequestForm()

    if form.validate_on_submit():
        # --- Encryption (Test #18) ---
        encrypted_reason = cipher_suite.encrypt(form.reason.data.encode('utf-8'))
        
        filename = None
        # --- File Upload Validation (Test #8) ---
        file = form.document.data
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            # Create uploads directory if it doesn't exist
            if not os.path.exists(app.config['UPLOAD_FOLDER']):
                os.makedirs(app.config['UPLOAD_FOLDER'])
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        elif file:
            flash('Invalid file type. Only PDF, PNG, JPG, or TXT allowed.', 'danger')
            return redirect(url_for('dashboard'))

        loan = LoanRequest(amount=float(form.amount.data),
                           reason_encrypted=encrypted_reason,
                           document_filename=filename,
                           borrower_id=current_user.id)
        db.session.add(loan)
        db.session.commit()
        
        log_action(f"Created loan request: ID {loan.id}, Amount ${loan.amount}", current_user.id)
        flash('Loan request submitted successfully!', 'success')
        return redirect(url_for('dashboard'))
    
    # --- Decryption for Display (Test #18) ---
    my_requests_db = LoanRequest.query.filter_by(borrower_id=current_user.id).order_by(LoanRequest.timestamp.desc()).all()
    my_requests = []
    for req in my_requests_db:
        try:
            req.reason_decrypted = cipher_suite.decrypt(req.reason_encrypted).decode('utf-8')
        except Exception:
            req.reason_decrypted = "[Decryption Error]"
        my_requests.append(req)

    # Get loans from *other* users
    available_loans_db = LoanRequest.query.filter(
        LoanRequest.status == 'Pending',
        LoanRequest.borrower_id != current_user.id
    ).order_by(LoanRequest.timestamp.desc()).all()
    
    available_loans = []
    for req in available_loans_db:
        try:
            # Test #19 (Input Encoding) is handled by utf-8
            req.reason_decrypted = cipher_suite.decrypt(req.reason_encrypted).decode('utf-8')
        except Exception:
            req.reason_decrypted = "[Decryption Error]"
        available_loans.append(req)

    logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.timestamp.desc()).limit(10).all()

    return render_template('dashboard.html', 
                           title='Dashboard', 
                           form=form, 
                           my_requests=my_requests, 
                           available_loans=available_loans,
                           logs=logs)

@app.route('/fund_loan/<int:loan_id>', methods=['POST'])
@login_required
def fund_loan(loan_id):
    loan = LoanRequest.query.get_or_404(loan_id)
    
    # --- Access Control (Test #14) ---
    if loan.borrower_id == current_user.id:
        flash('You cannot fund your own loan request.', 'danger')
        log_action(f"Failed fund attempt (self): ID {loan.id}", current_user.id)
        return redirect(url_for('dashboard'))
    
    if loan.status == 'Pending':
        loan.status = 'Funded'
        loan.lender_id = current_user.id
        db.session.commit()
        
        log_action(f"Funded loan: ID {loan.id}", current_user.id)
        flash(f'You have successfully funded loan request {loan.id}!', 'success')
    else:
        flash('This loan has already been funded.', 'warning')
        
    return redirect(url_for('dashboard'))

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    # Feature: Profile Update Page
    form = UpdateProfileForm()
    if form.validate_on_submit():
        current_user.username = form.username.data
        current_user.email = form.email.data
        db.session.commit()
        log_action("User updated profile", current_user.id)
        flash('Your profile has been updated!', 'success')
        return redirect(url_for('profile'))
    elif request.method == 'GET':
        form.username.data = current_user.username
        form.email.data = current_user.email
    return render_template('profile.html', title='Profile', form=form)

# --- Error Handlers (Test #9, #17) ---
# Feature: Error Handling

@app.errorhandler(404)
def error_404(error):
    """Handles Not Found errors."""
    return render_template('404.html', title="404 - Not Found"), 404

@app.errorhandler(500)
def error_500(error):
    """Handles internal server errors."""
    db.session.rollback() 
    app.logger.error(f"Internal Server Error: {error}")
    # Log the error, but don't show the user
    log_action("Internal Server Error (500) encountered", current_user.id if current_user.is_authenticated else -1)
    return render_template('500.html', title="500 - Error"), 500

@app.errorhandler(413)
def error_413(error):
    """Handles file upload too large."""
    flash('File upload failed. The file is too large (max 2MB).', 'danger')
    return redirect(url_for('dashboard'))

# --- Run the App ---
if __name__ == '__main__':
    with app.app_context():
        if not os.path.exists(app.config['UPLOAD_FOLDER']):
            os.makedirs(app.config['UPLOAD_FOLDER'])
        db.create_all()
    app.run(debug=False) # debug=False is crucial for security
