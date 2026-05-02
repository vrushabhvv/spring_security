package com.codingshuttle.youtube.hospitalManagement.security;

import com.codingshuttle.youtube.hospitalManagement.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

@Component
public class AuthUtil {
    @Value("${jwt.secretKey}")
    private String jwtSecretKey;//signature with the help of secret key

    //getter to  get secret key using  sha algorithm, header section
    private SecretKey getSecretKey() {
        return Keys.hmacShaKeyFor(jwtSecretKey.getBytes(StandardCharsets.UTF_8));
    }
    //creation of token

    public String generateToken(User user) {
        return Jwts.builder()
                .subject(user.getUsername())
                .claim("userId", user.getId().toString())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 1000 * 60 * 10))
                .signWith(getSecretKey())
                .compact();//builded token with user as payload,expiration this token will expire within 10 min, if user want to use this application after that then he
        //need to login again then he will get again new token, we can create refresh token from code so that it will be refreshed frequently. will create
        //new endpoint for refresh token after end of this tutorial.


// Interview one -liner
//👉 Access tokens are short-lived for security, and refresh tokens are used
// to generate new access tokens without forcing the user to log in again.

    }

    public String getUsernameFromToken(String token) {
      Claims claims = Jwts.parser()
                .verifyWith(getSecretKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();//see we added subject as username
    }
}
