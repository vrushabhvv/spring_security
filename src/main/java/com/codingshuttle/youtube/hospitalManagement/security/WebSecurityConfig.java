package com.codingshuttle.youtube.hospitalManagement.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@RequiredArgsConstructor
public class WebSecurityConfig {


    private final PasswordEncoder passwordEncoder;
    private final JwtAuthFilter jwtAuthFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity httpSecurity
    ) throws Exception {
//        httpSecurity.
//                authorizeHttpRequests(auth -> auth.
//                        requestMatchers("/public/**").permitAll() //allowing without authentication,will be able to access without login
//                        .requestMatchers("/admin/**").authenticated() //need authentication,shows login page
//                ).
//                formLogin(Customizer.withDefaults());

        //commenting above code to make notes
        httpSecurity
                .csrf(csrfConfig -> csrfConfig.disable())
                .sessionManagement(sessionConfig -> sessionConfig.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.
                                requestMatchers("/public/**", "/auth/**").permitAll()//these are public url, for this authorization is not required
//                        .requestMatchers("/admin/**").hasRole("ADMIN")
//                        .requestMatchers("/doctors/**").hasAnyRole("DOCTOR", "ADMIN")// commenting role part to check  authentication
                                .anyRequest().authenticated()
                ).addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
        ;
        //formLogin(Customizer.withDefaults());// we dont want this default form after jwt add
        return httpSecurity.build();

    }

//    @Bean
//    UserDetailsService userDetailsService() {
//        UserDetails user1 = User.withUsername("admin")
//                .password(passwordEncoder.encode("pass")).roles("ADMIN").build();
//        UserDetails user2 = User.withUsername("patient")
//                .password(passwordEncoder.encode("pass")).roles("PATIENT").build();
//        UserDetails user3 = User.withUsername("doctor")
//                .password(passwordEncoder.encode("doctor")).roles("DOCTOR").build();
//        return new InMemoryUserDetailsManager(user1, user2, user3);
//    } if you dont comment this then spring will use inMemory details, so commiting to use real DB.


    //jWT
    //need  authentication manager bean at runtime for AuthService
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration) throws Exception {
        return authenticationConfiguration.getAuthenticationManager();
    }
}
