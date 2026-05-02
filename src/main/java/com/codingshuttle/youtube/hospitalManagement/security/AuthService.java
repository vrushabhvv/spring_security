package com.codingshuttle.youtube.hospitalManagement.security;

import com.codingshuttle.youtube.hospitalManagement.dto.LoginRequestDto;
import com.codingshuttle.youtube.hospitalManagement.dto.LoginRespDto;
import com.codingshuttle.youtube.hospitalManagement.dto.SignUpRequestDto;
import com.codingshuttle.youtube.hospitalManagement.dto.SignUpResponseDto;
import com.codingshuttle.youtube.hospitalManagement.entity.User;
import com.codingshuttle.youtube.hospitalManagement.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final AuthenticationManager authenticationManager;//we have defined this in our configuration class
    private final AuthUtil authUtil;
    private final UserRepository userRepository;
    private  final PasswordEncoder passwordEncoder;

    public LoginRespDto login(LoginRequestDto loginRequestDto) {
        //delegate work to Authentication Manager,let him validate the username and password using
        //suitable provider, usually here it will use DaoAuthenticationProvider
        //if user is not authenticated  then will get error in authenticate() method,otherwise it will move to
        //next line.
        //it will internally call UserDetailsService implemented class and uses suitable provider,
        //but we implemented our own customUserDetailsService then use that.
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(loginRequestDto.getUsername(), loginRequestDto.getPassword())
        );
        //user  is authenticated, will create token.
        User user = (User) authentication.getPrincipal();

        String token = authUtil.generateToken(user);
        return new LoginRespDto(token, user.getUsername());

    }

    public SignUpResponseDto signUp(SignUpRequestDto signUpRequestDto) {
        //first  check whether user exists in  db
        User user = userRepository.findByUsername(signUpRequestDto.getUsername()).orElse(null);
        if (user != null) {
            throw new IllegalArgumentException("User already exists");
        }
        user = userRepository.save(User.builder()
                .username(signUpRequestDto.getUsername())
                .password(passwordEncoder.encode(signUpRequestDto.getPassword())).build()
        );
        return new SignUpResponseDto(user.getId(), user.getUsername());
    }
}
