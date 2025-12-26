# data-security-project
# Data Security SQL Project with Secure Role Management System (SRMS)

## 📌 Project Overview
This project is a comprehensive **Data Security implementation** using **Microsoft SQL Server**
combined with a **Python-based Secure Role Management System (SRMS) GUI**.

The project demonstrates how to design, implement, and test secure database systems
by applying advanced security concepts such as:
- Role-Based Access Control (RBAC)
- Multi-Level Security (MLS)
- Inference Control
- Flow Control
- Secure Stored Procedures

It also includes detailed documentation, security audits, and testing guides.

---

## 🎯 Project Objectives
- Design a secure relational database system
- Implement fine-grained access control using roles and permissions
- Prevent unauthorized data access and inference attacks
- Enforce secure information flow between database components
- Validate security requirements through testing and verification
- Provide a user-friendly GUI for secure interaction with the system

---

## 🧩 Project Components

### 1️⃣ SQL Scripts
The SQL scripts are organized in a logical execution order:

- **01_DatabaseSetup.sql**  
  Initializes the database and core configurations

- **02_Tables.sql**  
  Creates database tables with security considerations

- **03_Roles_Permissions.sql**  
  Implements Role-Based Access Control (RBAC)

- **04_Views_MLS.sql**  
  Applies Multi-Level Security (MLS) using views

- **05_StoredProcedures_Part1.sql**  
  Secure stored procedures (Part 1)

- **06_StoredProcedures_Part2.sql**  
  Secure stored procedures (Part 2)

- **07_InferenceControl.sql**  
  Prevents inference attacks through controlled queries

- **08_FlowControl.sql**  
  Enforces secure information flow policies

- **09_SampleData.sql**  
  Sample data for testing and validation

- **10_TestingScript.sql**  
  Test cases to validate security controls

---

### 2️⃣ Secure Role Management System (GUI)
Implemented using Python to provide secure access to the database:

- **SRMS_GUI.py**  
  Basic secure GUI for role-based access

- **SRMS_GUI_Enhanced.py**  
  Enhanced version with additional validation and security checks

---

### 3️⃣ Documentation
The project includes extensive documentation to support analysis and verification:

- **PROJECT_SUMMARY.md** – High-level project summary  
- **IMPLEMENTATION_SUMMARY.md** – Detailed implementation details  
- **FINAL_SECURITY_REPORT.md** – Final security evaluation report  
- **SECURITY_MATRIX_VERIFICATION.md** – Security requirements matrix  
- **SECURITY_QUICK_REFERENCE.md** – Quick security reference  
- **SECURITY_TESTING_GUIDE.md** – Security testing procedures  
- **FLOW_CONTROL_SECURITY.md** – Flow control design and validation  
- **GUI_REQUIREMENTS_VERIFICATION.md** – GUI security requirements  
- **DOCUMENTATION_INDEX.md** – Documentation navigation index  

Additional text-based references:
- `requirements.txt`
- `security_audit.txt`
- `TESTING_QUICK_REFERENCE.txt`

---

## 🔐 Security Features
- Role-Based Access Control (RBAC)
- Multi-Level Security (MLS)
- Secure Views and Stored Procedures
- Inference Control mechanisms
- Information Flow Control
- Input validation and secure execution
- Separation of privileges

⚠️ **Security Note:**  
Sensitive information such as login credentials is intentionally excluded
from this repository and managed locally for security reasons.

---

## 🛠 Technologies Used
- Microsoft SQL Server
- SQL (DDL & DML)
- Python
- Database Security Principles
- Secure Software Design

---

## ▶️ How to Run the Project

### Database Setup
1. Execute SQL scripts in order (01 → 10)
2. Ensure SQL Server is running
3. Verify roles and permissions

### GUI Execution
1. Install Python
2. Configure database connection locally
3. Run:
