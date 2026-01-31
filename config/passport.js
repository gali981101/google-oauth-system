const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20");

const User = require("../models/user-model");
const LocalStrategy = require("passport-local");
const bcrypt = require("bcrypt");

passport.serializeUser((user, done) => {
  console.log("Serialize User...");
  done(null, user._id);
});

passport.deserializeUser(async (_id, done) => {
  console.log(
    "Deserialize User... 使用serializeUser儲存的id，去找到資料庫內的資料",
  );
  let foundUser = await User.findOne({ _id });
  done(null, foundUser);
});

passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.clientID,
      clientSecret: process.env.clientSecret,
      callbackURL: "/auth/google/redirect",
    },
    async (accessToken, refreshToken, profile, done) => {
      
      let foundUser = await User.findOne({ googleID: profile.id }).exec();

      if (foundUser) {
        console.log("使用者已經註冊過了。無須存入資料庫內。");

        if (!foundUser.thumbnail && profile.photos?.length) {
          foundUser.thumbnail = profile.photos[0].value;
          await foundUser.save();
        }

        done(null, foundUser);
      } else {
        console.log("偵測到新用戶。須將資料存入資料庫內");

        let newUser = new User({
          name: profile.displayName,
          googleID: profile.id,
          thumbnail: profile.photos[0].value,
          email: profile.emails[0].value,
        });

        let savedUser = await newUser.save();
        console.log("成功創建新用戶。");
        
        done(null, savedUser);
      }
    },
  ),
);

passport.use(
  new LocalStrategy(async (username, password, done) => {
    
    let foundUser = await User.findOne({ email: username });

    if (foundUser) {
      let result = await bcrypt.compare(password, foundUser.password);

      if (result) {
        done(null, foundUser);
      } else {
        done(null, false);
      }
    } else {
      done(null, false);
    }
  }),
);
