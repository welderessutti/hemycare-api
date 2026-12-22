package com.hemycare.api;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.modulith.events.CompletedEventPublications;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@Import(TestcontainersConfiguration.class)
@TestPropertySource("classpath:smtp-test.properties")
@SpringBootTest
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class HemycareApiApplicationTests {

    @Test
    void contextLoadsWithAnEmptyPublicationRegistry(@Autowired CompletedEventPublications publications) {
        assertThat(publications.findAll()).isEmpty();
    }

    @Test
    @Transactional
    void catalogUsesGeneratedIdsAndACompositeMembershipKey(@Autowired JdbcTemplate jdbc) {
        UUID type = jdbc.queryForObject("""
                insert into exam_type (code, name) values ('test', 'Test') returning id
                """, UUID.class);
        UUID schema = jdbc.queryForObject("""
                insert into exam_schema (exam_type_id, code, name) values (?, 'test', 'Test') returning id
                """, UUID.class, type);
        UUID definition = jdbc.queryForObject("""
                insert into exam_definition (exam_type_id, code, label, value_type)
                values (?, 'test', 'Test', 'INTEGER') returning id
                """, UUID.class, type);
        assertThat(new UUID[]{type, schema, definition}).allSatisfy(id -> assertThat(id.version()).isEqualTo(7));

        String insert = """
                insert into exam_schema_definition (schema_id, definition_id, exam_type_id, display_order)
                values (?, ?, ?, ?) on conflict (schema_id, definition_id) do nothing
                """;
        assertThat(jdbc.update(insert, schema, definition, type, 1)).isOne();
        assertThat(jdbc.update(insert, schema, definition, type, 2)).isZero();
    }
}
