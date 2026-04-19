package fpt.tuanhm43.authentication.mappers;

import fpt.tuanhm43.authentication.dtos.auth.request.RegisterRequest;
import fpt.tuanhm43.authentication.entities.User;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;

@Mapper(componentModel = "spring")
public interface UserMapper {

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "role", constant = "ROLE_USER")
    User toUser(RegisterRequest request);
}