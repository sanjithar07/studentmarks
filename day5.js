const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const cors = require("cors");

const PORT = 3000;
const app=express();
const JWT_SECRET = "mysecretkey";

const router = express.Router();

app.use(express.json());
app.use(cors());

mongoose.connect("mongodb://127.0.0.1:27017/kongu")
.then(()=>console.log("MongoDB Connected"))
.catch(err=>console.log(err));

const data = new mongoose.Schema({
    Roll_no:{
        type:String,
        required:true,
        unique:true
    },
    name:
    {   
        type:String,
        required:true
    },
    password:{
        type:String,
        required:true
    },
    Tamil:{
        type:Number,
        required:true
    },
    English:{
        type:Number,
        required:true
    },

    Maths:{
        type:Number,
        required:true
    },

    Science:{
        type:Number,
        required:true
    },

    Social:{
        type:Number,
        required:true
    }
});

const Person = mongoose.model("PersonFinal", data);

app.post("/register", async (req, res) => {
    try{
        const { Roll_no, name, password, Tamil, English, Maths,Science,Social} = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);
        const person = new Person({
            Roll_no,
            name,
            password: hashedPassword,
            Tamil,
            English,
            Maths,
            Science,
            Social
        });
        await person.save();
        res.status(201).json({message: "Registered successfully"});
    }
    catch(err){
        res.status(500).json({ error: err.message});
    }
});


app.post("/login",async(req,res)=>{
    try{
    const{Roll_no,password}=req.body;
    const user = await Person.findOne({Roll_no});
    if (!user) {
            return res.status(401).json({ message: "User not found" });
        }
    const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ message: "Invalid password" });
        }

    const token = jwt.sign(
        {Roll_no:user.Roll_no},
        JWT_SECRET,
        {expiresIn:"1h"}
    
    );
    res.json({token});
    }
    catch(err){
        res.status(500).json({error:err.message});
    }

});


const authMiddleware = async (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
        return res.status(401).json({ message: "No token provided" });
    }

    const token = authHeader.split(" ")[1];

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        const user = await Person.findOne({ Roll_no: decoded.Roll_no })
                                 .select("-password");

        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        req.user = user; 
        next();
    } catch (err) {
        res.status(401).json({ message: "Invalid or expired token" });
    }
};


app.get("/verify-token", authMiddleware, (req, res) => {
    res.json({
        message: "Token valid",
        user: req.user
    });
});


router.get("/:Roll_no", authMiddleware, async (req, res) => {
    const person = await Person.findOne({ Roll_no: req.params.Roll_no })
                               .select("-password");

    if (!person) {
        return res.status(404).json({ message: "Student not found" });
    }

    res.json(person);
});

app.use("/person",router);

app.listen(3000, () => {
    console.log(`Server is running on http://localhost:${PORT}`)
});