# app.py
# E-Commerce Web Application using Flask + MongoDB

from flask import Flask, request, jsonify
from flask_pymongo import PyMongo
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity
)

app = Flask(__name__)

# MongoDB Configuration
app.config["MONGO_URI"] = "mongodb://localhost:27017/ecommerceDB"

# JWT Configuration
app.config["JWT_SECRET_KEY"] = "secretkey"

mongo = PyMongo(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)

# -------------------------------
# USER REGISTRATION
# -------------------------------
@app.route("/register", methods=["POST"])
def register():

    data = request.json

    username = data["username"]
    password = data["password"]
    role = data.get("role", "User")

    # Check if user exists
    existing_user = mongo.db.users.find_one({"username": username})

    if existing_user:
        return jsonify({"message": "User already exists"}), 400

    # Hash password
    hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

    mongo.db.users.insert_one({
        "username": username,
        "password": hashed_password,
        "role": role
    })

    return jsonify({"message": "User Registered Successfully"})


# -------------------------------
# LOGIN
# -------------------------------
@app.route("/login", methods=["POST"])
def login():

    data = request.json

    username = data["username"]
    password = data["password"]

    user = mongo.db.users.find_one({"username": username})

    if user and bcrypt.check_password_hash(user["password"], password):

        token = create_access_token(
            identity={
                "username": username,
                "role": user["role"]
            }
        )

        return jsonify({
            "token": token,
            "role": user["role"]
        })

    return jsonify({"message": "Invalid Credentials"}), 401


# -------------------------------
# ADD PRODUCT (Admin Only)
# -------------------------------
@app.route("/products", methods=["POST"])
@jwt_required()
def add_product():

    current_user = get_jwt_identity()

    if current_user["role"] != "Admin":
        return jsonify({"message": "Access Denied"}), 403

    data = request.json

    product = {
        "name": data["name"],
        "price": data["price"],
        "stock": data["stock"]
    }

    mongo.db.products.insert_one(product)

    return jsonify({"message": "Product Added"})


# -------------------------------
# GET PRODUCTS
# -------------------------------
@app.route("/products", methods=["GET"])
def get_products():

    products = []

    for product in mongo.db.products.find():

        products.append({
            "id": str(product["_id"]),
            "name": product["name"],
            "price": product["price"],
            "stock": product["stock"]
        })

    return jsonify(products)


# -------------------------------
# PLACE ORDER
# -------------------------------
@app.route("/orders", methods=["POST"])
@jwt_required()
def place_order():

    current_user = get_jwt_identity()

    data = request.json

    order = {
        "username": current_user["username"],
        "items": data["items"],
        "total": data["total"],
        "status": "Pending"
    }

    mongo.db.orders.insert_one(order)

    return jsonify({"message": "Order Placed Successfully"})


# -------------------------------
# GET USER ORDERS
# -------------------------------
@app.route("/orders", methods=["GET"])
@jwt_required()
def get_orders():

    current_user = get_jwt_identity()

    orders = []

    for order in mongo.db.orders.find({
        "username": current_user["username"]
    }):

        orders.append({
            "items": order["items"],
            "total": order["total"],
            "status": order["status"]
        })

    return jsonify(orders)


# -------------------------------
# UPDATE ORDER STATUS (Admin)
# -------------------------------
@app.route("/orders/<order_id>", methods=["PUT"])
@jwt_required()
def update_order(order_id):

    current_user = get_jwt_identity()

    if current_user["role"] != "Admin":
        return jsonify({"message": "Access Denied"}), 403

    data = request.json

    mongo.db.orders.update_one(
        {"_id": order_id},
        {"$set": {"status": data["status"]}}
    )

    return jsonify({"message": "Order Updated"})


# -------------------------------
# HOME
# -------------------------------
@app.route("/")
def home():
    return "E-Commerce API Running"


# -------------------------------
# RUN SERVER
# -------------------------------
if __name__ == "__main__":
    app.run(debug=True)
