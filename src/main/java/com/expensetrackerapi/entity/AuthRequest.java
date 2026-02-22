package com.expensetrackerapi.entity;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
// Login request payload for /auth/getToken.
public class AuthRequest {

    private String username;
    private String password;
}
