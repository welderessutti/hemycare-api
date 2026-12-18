package com.hemycare.api;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;

class ArchitectureTests {
    private static final String APPLICATION_CLASSES =
            HemycareApiApplication.class.getProtectionDomain().getCodeSource().getLocation().toExternalForm();
    private static final ImportOption PRODUCTION_CLASSES =
            location -> location.asURI().toString().startsWith(APPLICATION_CLASSES);

    @Test
    void verifiesModulithBoundaries() {
        ApplicationModules.of(HemycareApiApplication.class, PRODUCTION_CLASSES).verify();
    }

    @Test
    void keepsDomainAndApplicationIndependentOfInfrastructure() {
        JavaClasses core = new ClassFileImporter().withImportOption(PRODUCTION_CLASSES)
                .importPackages("com.hemycare.api.identity");

        classes().that().resideInAPackage("..identity.domain..")
                .should().onlyDependOnClassesThat().resideInAnyPackage("java..", "..identity.domain..").check(core);
        classes().that().resideInAPackage("..identity.application..")
                .should().onlyDependOnClassesThat()
                .resideInAnyPackage("java..", "..identity.domain..", "..identity.application..").check(core);
    }
}
