package com.expensetrackerapi.repository;

import com.expensetrackerapi.entity.UserInfo;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

// Repository for UserInfo with email lookup support.
public interface UserInfoRepository extends JpaRepository<UserInfo,Long> {
    Optional<UserInfo> findByEmail(String email);
}
