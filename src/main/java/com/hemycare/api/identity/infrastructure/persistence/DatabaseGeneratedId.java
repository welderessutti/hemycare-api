package com.hemycare.api.identity.infrastructure.persistence;

import org.hibernate.annotations.IdGeneratorType;
import org.hibernate.dialect.Dialect;
import org.hibernate.id.PostInsertIdentifierGenerator;

import java.lang.annotation.Retention;
import java.lang.annotation.Target;

import static java.lang.annotation.ElementType.FIELD;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

@IdGeneratorType(DatabaseGeneratedId.Generator.class)
@Retention(RUNTIME)
@Target(FIELD)
@interface DatabaseGeneratedId {
    class Generator implements PostInsertIdentifierGenerator {
        // Omitting the ID lets PostgreSQL apply the Flyway-defined uuidv7() default.
        @Override
        public boolean referenceColumnsInSql(Dialect dialect) {
            return false;
        }

        @Override
        public String[] getReferencedColumnValues(Dialect dialect) {
            return null;
        }
    }
}
