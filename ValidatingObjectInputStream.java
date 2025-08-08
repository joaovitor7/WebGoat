package org.owasp.webgoat.security;

import java.io.*;
import java.util.*;

public class ValidatingObjectInputStream extends ObjectInputStream {
    private final Set<String> validClassNames = new HashSet<>();
    
    public ValidatingObjectInputStream(InputStream inputStream) throws IOException {
        super(inputStream);
    }
    
    public void accept(Class<?>... classes) {
        for (Class<?> clazz : classes) {
            validClassNames.add(clazz.getName());
        }
    }
    
    @Override
    protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
        String className = desc.getName();
        if (!validClassNames.contains(className)) {
            throw new InvalidClassException("Unauthorized deserialization attempt", className);
        }
        return super.resolveClass(desc);
    }
}