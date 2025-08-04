const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const dotenv = require("dotenv");
dotenv.config();


const User = require("./models/User");

const app = express();
const PORT = process.env.PORT || 3000;



app.use(express.json());
app.use(cors());


mongoose.connect(process.env.MONGODB_URL, { useNewUrlParser: true, useUnifiedTopology: true })
    .then(() => console.log("MongoDB connected"))
    .catch(err => console.error("MongoDB connection error:", err));



    app.listen(PORT,()=>{
        console.log(`Server is running on port ${PORT}`);
    },)


    app.post("/api/signup",async(req, res) =>{
        try {
            const {email, password} = req.body;
            const existingUser = await User.findOne({email})
            console.log(existingUser);

            if(existingUser){
                return res.status(500).json({message:"Email already in Use"})
            }

            const hassedPassword  = await bcrypt.hash(password, 10);

            const newUser = new User({
                email,
                password:hassedPassword
            });


            await newUser.save();
            res.status(201).json({message:"User created successfully"});
            
        } catch (error) {
            console.log("Error in signup:", error);
            res.status(500).json({ message: "Internal server error" });
        }
    });
    app.post("/api/signin",async(req, res) =>{
        try {


            const {email, password} = req.body;

            const user = await User.findOne({email});
            if(!user){
                return res.status(400).json({message:"Invalid email or password"});
            }

            const isPasswordValid = await bcrypt.compare(password, user.password);
            if(!isPasswordValid){
                return res.status(400).json({message:"Invalid email or password"});
            }

            const token = jwt.sign({
                userId:user._id,
                email:user.email,

            }, process.env.SECRET, {expiresIn:"1h"});
 
            res.json({token,user:{email:user.email}});
            
        } catch (error) {
            console.log("Error in signup:", error);
            res.status(500).json({ message: "Internal server error" });
        }
    });



    function authenticateToken(req, res, next) {
        const authHeader = req.headers['authorization'];
        const token = authHeader && authHeader.split(' ')[1];

        if(!token){
            return res.status(401).json({message:"Access token is missing"});
        }


        try{

            const decoded = jwt.verify(token, process.env.SECRET);
            req.user = decoded;
            next();

        }catch(error){
            return res.status(403).json({message:"Invalid token"});
        }
    }



    app.get("/api/profile",authenticateToken, async(req,res)=>{
        try {
            const user = await User.findById(req.user.userId).select("-password");
            if(!user){
                return res.status(404).json({message:"User not found"});
            }
            res.json({user});
        } catch (error) {
            console.log("Error fetching profile:", error);
            res.status(500).json({ message: "Internal server error" });
        }
    })